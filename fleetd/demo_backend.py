"""In-memory DemoBackend plugging DemoStore into the real FleetHTTPServer.

Runs 100% of FleetHTTPServer's real route handlers and `build_sessions_provider_payload`
over synthetic in-memory fixture state — zero PTYs, iTerm2, Keychain, usage probes,
Tailscale calls, or reads/writes to `~/.ip-fleet`.
"""
from __future__ import annotations

import json
import threading
import urllib.parse
from typing import Any, Callable

from .backend import FleetBackend
from .briefs import annotate_briefs as _real_annotate_briefs
from .demo_store import (
    DEFAULT_DEMO_PORT,
    DemoInsufficientDiskError,
    DemoStore,
    is_owner_alias,
    scan_for_leaks,
)


class DemoBackend(FleetBackend):
    """Fake backend backed exclusively by an in-memory `DemoStore`."""

    is_demo: bool = True

    def __init__(
        self,
        store: DemoStore,
        *,
        port: int = DEFAULT_DEMO_PORT,
        guard_leaks: bool = True,
        auto_reply: bool = True,
        on_bump: Callable[[], None] | None = None,
    ) -> None:
        self.store = store
        self.port = int(port)
        self.guard_leaks = bool(guard_leaks)
        self.auto_reply = bool(auto_reply)
        self.on_bump = on_bump
        self._timer_lock = threading.Lock()
        self._timers: list[threading.Timer] = []
        self._owner_sends_lock = threading.Lock()
        self._owner_sends: dict[str, list[dict[str, Any]]] = {}

    def cancel_timers(self) -> None:
        with self._timer_lock:
            timers = self._timers[:]
            self._timers.clear()
        for t in timers:
            try:
                t.cancel()
            except Exception:
                pass

    def _schedule_auto_reply(self, name: str) -> None:
        if not self.auto_reply:
            return
        delay = getattr(self.store, "_auto_reply_delay_sec", None)
        if delay is None or delay <= 0:
            return
        clk = self.store.get_clock()
        if clk.get("paused"):
            return
        speed = float(clk.get("speed") or 1.0)
        if speed <= 0.0:
            return
        wall_delay = float(delay) / speed

        def _fire() -> None:
            try:
                if self.is_clock_paused():
                    return
                self.store.post_demo_assistant_reply(name)
                if self.on_bump:
                    self.on_bump()
            except Exception:
                pass

        tm = threading.Timer(wall_delay, _fire)
        tm.daemon = True
        with self._timer_lock:
            self._timers = [x for x in self._timers if x.is_alive()]
            self._timers.append(tm)
        tm.start()

    def health_payload(self, port: int) -> dict[str, Any]:
        clk = self.store.get_clock()
        return {
            "ok": True,
            "port": port,
            "demo": True,
            "fixture": self.store.fixture_name,
            "mode": self.store.mode,
            "clock_t": clk["t"],
            "clock_paused": clk["paused"],
        }

    def provider_meta(self, port: int) -> dict[str, Any]:
        home_url = (
            "fleet://deck"
            if (self.store.film_mode and not self.store.allow_po_refs)
            else f"http://127.0.0.1:{port}"
        )
        return {
            "home_url": home_url,
            "project_catalog": self.store.get_project_catalog(),
            "project_pauses": self.store.get_project_pauses(),
        }

    def is_clock_paused(self) -> bool:
        return bool(self.store.get_clock().get("paused", False))

    def clock_signature(self) -> Any:
        clk = self.store.get_clock()
        return (round(float(clk["t"]), 2), bool(clk["paused"]), int(clk["events_applied"]))

    def guard_response_bytes(self, path: str, raw_bytes: bytes) -> bytes:
        if not self.guard_leaks or not path.startswith("/api/"):
            return raw_bytes
        if path == "/api/demo/scan":
            return raw_bytes
        try:
            text = raw_bytes.decode("utf-8", errors="ignore")
            try:
                obj: Any = json.loads(text)
            except ValueError:
                obj = text
            hits = scan_for_leaks(
                obj,
                path=path,
                check_film_rules=self.store.film_mode,
                allow_po_refs=self.store.allow_po_refs,
            )
            if hits:
                raise RuntimeError(f"Demo leak guard blocked response for {path}: {hits[:3]}")
        except RuntimeError:
            raise
        except Exception:
            pass
        return raw_bytes

    def handle_demo_route(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body_json: dict[str, Any],
        port: int,
    ) -> tuple[int, dict[str, Any], bool] | None:
        if method == "GET" and path == "/api/demo/clock":
            return 200, self.store.get_clock(), False

        if method == "GET" and path == "/api/demo/markers":
            clk = self.store.get_clock()
            return 200, {"fixture": clk["fixture"], "duration_sec": clk["duration_sec"], "markers": clk["markers"]}, False

        if method == "GET" and path == "/api/demo/scan":
            violations = self.store.scan_all(port=port)
            return 200, {"ok": len(violations) == 0, "count": len(violations), "violations": violations}, False

        if method == "POST" and path == "/api/demo/clock":
            try:
                clk = self.store.set_clock(
                    t=body_json.get("t") if "t" in body_json else None,
                    frame=body_json.get("frame") if "frame" in body_json else None,
                    fps=body_json.get("fps") if "fps" in body_json else None,
                    delta=body_json.get("delta") if "delta" in body_json else None,
                    paused=body_json.get("paused") if "paused" in body_json else None,
                    speed=body_json.get("speed") if "speed" in body_json else None,
                    marker=body_json.get("marker") if "marker" in body_json else None,
                )
                out: dict[str, Any] = {"ok": True, "clock": clk}
                if body_json.get("include_state"):
                    out["state"] = self.store.build_state_payload(port=port)
                return 200, out, True
            except Exception as e:
                return 400, {"ok": False, "error": str(e)}, False

        if method == "POST" and path == "/api/demo/reset":
            self.cancel_timers()
            clk = self.store.reset(t=body_json.get("t") if "t" in body_json else None)
            out = {"ok": True, "clock": clk}
            if body_json.get("include_state"):
                out["state"] = self.store.build_state_payload(port=port)
            return 200, out, True

        if method == "POST" and path.startswith("/api/demo/sessions/") and path.endswith("/reply"):
            name = urllib.parse.unquote(path[len("/api/demo/sessions/") : -len("/reply")])
            text = str(body_json.get("text") or body_json.get("message") or "").strip()
            if not text:
                return 400, {"error": "Reply text cannot be empty"}, False
            try:
                res = self.store.post_demo_assistant_reply(name, text)
                return 200, res, True
            except Exception as e:
                return 400, {"error": str(e)}, False

        if method == "POST" and path == "/api/demo/vault/agent-mode-on":
            return 200, self.store.vault_agent_mode_on(), True

        if method == "POST" and path == "/api/demo/onetap/tap":
            res = self.store.onetap_tap(
                float(body_json.get("x", 0.36)),
                float(body_json.get("y", 0.54)),
            )
            return (200 if res.get("ok") else 400), res, bool(res.get("ok"))

        if method == "POST" and path == "/api/demo/onetap/done":
            return 200, self.store.onetap_done(), True

        if method == "POST" and path == "/api/demo/devices/deny":
            sid = str(body_json.get("stable_id") or body_json.get("device_id") or "")
            return 200, self.store.device_deny(sid), True

        if method == "POST" and path.startswith("/api/agent-browser/tap/"):
            tap_act = path[len("/api/agent-browser/tap/") :].strip().lower()
            st_code, payload = self.tap_action(tap_act, body_json if isinstance(body_json, dict) else {})
            mutated = tap_act in ("input", "done") and st_code < 400
            return st_code, payload, mutated

        return None

    # -- State & sessions -------------------------------------------------
    def build_state_payload(self, force_usage_refresh: bool = False) -> dict[str, Any]:
        return self.store.build_state_payload(port=self.port)

    def list_sessions(self) -> list[dict[str, Any]]:
        return self.store.list_sessions()

    def list_parked_sessions(self, live_sessions: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        return self.store.list_parked_sessions()

    def find_session(self, name: str) -> dict[str, Any] | None:
        return self.store.find_session(name)

    def find_exact_session(self, name: str) -> dict[str, Any] | None:
        return self.store.find_exact_session(name)

    def get_self_node(self) -> dict[str, Any]:
        return self.store.get_self_node()

    def list_peers(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        return []

    def get_peer(self, node_id: str) -> dict[str, Any] | None:
        return None

    # -- Session actions & inspection -------------------------------------
    def peek_session(self, name: str, lines: int = 80) -> dict[str, Any]:
        return self.store.get_session_peek(name, lines=lines)

    def read_chat_messages(self, sess: dict[str, Any], limit: int = 45) -> list[dict[str, Any]]:
        detail = self.store.get_session_detail(str(sess.get("name") or ""))
        if not detail:
            return []
        chat = detail.get("chat") or []
        return chat[-max(1, int(limit)) :]

    def record_owner_send(
        self,
        session: str,
        text: str,
        *,
        source: str = "local-deck",
        brief: str = "",
        at_ms: int | None = None,
        sent_at: str | None = None,
        client_msg_id: str | None = None,
    ) -> dict[str, Any]:
        from datetime import datetime, timezone

        clean_sess = str(session or "").strip()
        clean_text = str(text or "").strip()[:65536]
        if not clean_sess or not clean_text:
            return {}
        now_ms: int | None = int(at_ms) if at_ms is not None else None
        if now_ms is None and sent_at:
            raw_iso = str(sent_at).strip()
            try:
                if raw_iso.endswith("Z"):
                    raw_iso = raw_iso[:-1] + "+00:00"
                dt_obj = datetime.fromisoformat(raw_iso)
                if dt_obj.tzinfo is None:
                    dt_obj = dt_obj.replace(tzinfo=timezone.utc)
                now_ms = int(dt_obj.timestamp() * 1000)
            except ValueError:
                now_ms = None
        if now_ms is None:
            now_ms = int(self.store.now_epoch() * 1000)
        sent_at_iso = str(sent_at or "").strip() or datetime.fromtimestamp(
            now_ms / 1000.0, tz=timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        clean_mid = str(client_msg_id or "").strip()[:80]
        entry = {
            "session": clean_sess,
            "text": clean_text,
            "at": now_ms,
            "sent_at": sent_at_iso,
            "source": str(source or "local-deck").strip() or "local-deck",
            "brief": str(brief or "").strip(),
        }
        if clean_mid:
            entry["client_msg_id"] = clean_mid
        key = clean_sess.lower()
        with self._owner_sends_lock:
            rows = self._owner_sends.setdefault(key, [])
            rows.append(entry)
            self._owner_sends[key] = rows[-50:]
        return dict(entry)

    def list_owner_sends(self, session: str, *, limit: int = 50) -> list[dict[str, Any]]:
        key = str(session or "").strip().lower()
        if not key:
            return []
        lim = max(1, min(50, int(limit or 50)))
        with self._owner_sends_lock:
            return [dict(r) for r in (self._owner_sends.get(key) or [])[-lim:]]

    def send_message(
        self,
        name: str,
        message: str,
        sender: str = "owner",
        interrupt: bool = False,
        *,
        sender_cwd: str | None = None,
    ) -> dict[str, Any]:
        res = self.store.send_message(name, message, sender=sender, interrupt=interrupt)
        if isinstance(res, dict) and res.get("delivered"):
            self._schedule_auto_reply(str(res.get("to") or name))
        return res

    def interrupt_session(self, name: str) -> dict[str, Any]:
        return self.store.interrupt_session(name)

    def stop_bg_procs(self, sess: dict[str, Any], target_pids: Any = None) -> dict[str, Any]:
        return self.store.stop_bg_procs(str(sess.get("name") or ""), target_pids)

    def park_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.park_session(
            name,
            handoff_path=kwargs.get("handoff_path"),
            force=bool(kwargs.get("force", False)),
            stop_bg=bool(kwargs.get("stop_bg", False)),
        )

    def reopen_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.reopen_session(
            name,
            cli=kwargs.get("cli"),
            account=kwargs.get("account"),
            model=kwargs.get("model"),
            effort=kwargs.get("effort"),
            prompt=kwargs.get("prompt"),
        )

    def handoff_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        target_acc = str(kwargs.get("target_account") or "").strip()
        if not target_acc:
            raise ValueError("Missing target 'account' for handoff")
        sess = self.store.find_session(name)
        if not sess:
            raise ValueError(f"Live session not found: {name}")
        sname = str(sess["name"])
        old_cli = str(sess.get("cli") or "claude")
        target_cli = str(kwargs.get("cli") or "").strip().lower()
        if not target_cli:
            with self.store._lock:
                acc_obj = next((a for a in (self.store._state.get("accounts") or []) if a.get("id") == target_acc), None)
                if acc_obj and acc_obj.get("cli"):
                    target_cli = str(acc_obj["cli"]).lower()
        cli = target_cli or old_cli
        old_acc = str(sess.get("account") or "")
        res = self.store.spawn_session(
            name=sname,
            cli=cli,
            account=target_acc,
            cwd=str(sess.get("cwd") or ""),
            role=str(sess.get("role") or "worker"),
            prompt=f"Continue {sname} on {target_acc} from handoff.",
            migrate_from=sname,
        )
        mode = "handoff" if old_cli == "claude" else "move"
        parked_name = f"{sname}--{old_acc or 'prev'}" if old_cli == "claude" else None
        handoff_name = f"{sname}-handoff" if (self.store.film_mode and not self.store.allow_po_refs) else (f"{sname}-demo.md" if old_cli == "claude" else "")
        handoff_from = {"account": old_acc, "mode": mode, "parked_name": parked_name, "handoff_name": handoff_name}
        handoff_to = {"name": sname, "account": target_acc, "handoff_name": handoff_name} if old_cli == "claude" else None
        if old_cli == "claude" and parked_name:
            with self.store._lock:
                self.store._state["parked"] = [
                    p for p in self.store._state["parked"] if str(p.get("name") or "").lower() != parked_name.lower()
                ]
                self.store._state["parked"].insert(
                    0,
                    {
                        "name": parked_name,
                        "original_name": sname,
                        "cli": old_cli,
                        "account": old_acc,
                        "role": str(sess.get("role") or "worker"),
                        "project": str(sess.get("project") or ""),
                        "project_id": str(sess.get("project_id") or ""),
                        "project_label": str(sess.get("project_label") or ""),
                        "model": str(sess.get("model") or ""),
                        "effort": str(sess.get("effort") or ""),
                        "session_id": sess.get("session_id"),
                        "handoff_name": handoff_name,
                        "handoff_to": handoff_to,
                        "state": "parked",
                        "parked_at": self.store.now_epoch(),
                    },
                )
        return {
            "ok": True,
            "mode": mode,
            "name": sname,
            "cli": cli,
            "from_account": old_acc,
            "to_account": target_acc,
            "parked_name": parked_name,
            "parked_session_id": sess.get("session_id") if cli == "claude" else None,
            "handoff_name": handoff_name,
            "handoff_from": handoff_from,
            "handoff_to": handoff_to,
            "recovery_hint": (
                f"Started fresh {sname} on {target_acc} from handoff; previous {old_acc} seat parked as {parked_name}."
                if cli == "claude"
                else f"Moved {sname} to {target_acc} (same CLI)."
            ),
            "spawn": res,
        }

    def spawn_session(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.spawn_session(
            name=str(kwargs.get("name") or ""),
            cli=str(kwargs.get("cli") or "claude"),
            account=kwargs.get("account"),
            cwd=str(kwargs.get("cwd") or ""),
            role=str(kwargs.get("role") or "worker"),
            prompt=str(kwargs.get("prompt") or ""),
            model=kwargs.get("model"),
            effort=kwargs.get("effort"),
            migrate_from=kwargs.get("migrate_from"),
            needs_tags=kwargs.get("needs_tags"),
            node=kwargs.get("node"),
        )

    def set_session_paused(self, name: str, paused: bool) -> dict[str, Any]:
        return self.store.pause_session(name, paused)

    def set_session_needs_tags(self, name: str, needs_tags: list[str], **kwargs: Any) -> dict[str, Any]:
        return self.store.set_session_tags(
            name,
            needs_tags,
            migrate_if_needed=bool(kwargs.get("migrate_if_needed", False)),
        )

    def list_unstarted_manifest_sessions(
        self, live_sessions: list[dict[str, Any]] | None = None, *, include_paused: bool = False
    ) -> list[dict[str, Any]]:
        return []

    def relaunch_manifest(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.relaunch_unstarted()

    def relaunch_seat_in_place(self, name: str, **kwargs: Any) -> dict[str, Any]:
        sess = self.store.find_session(name)
        if not sess:
            raise ValueError(f"Live seat not found: {name}")
        return {
            "ok": True,
            "seat": str(sess.get("name") or name),
            "dry_run": bool(kwargs.get("dry_run", False)),
            "params": {
                "name": str(sess.get("name") or name),
                "migrate_from": str(sess.get("name") or name),
                "cli": str(sess.get("cli") or "claude"),
                "account": str(sess.get("account") or ""),
                "role": str(sess.get("role") or "worker"),
                "cwd": str(sess.get("cwd") or ""),
                "model": sess.get("model"),
                "effort": sess.get("effort"),
                "resume_id": sess.get("session_id"),
                "headless": True,
            },
            "result": {"ok": True, "name": str(sess.get("name") or name)},
        }

    def get_seat_no_auto_relaunch(self, name: str) -> dict[str, Any]:
        from .pins import seat_no_auto_relaunch

        sess = self.store.find_session(name)
        if not sess:
            raise ValueError(f"Seat not found: {name}")
        val, src = seat_no_auto_relaunch(sess)
        return {"ok": True, "seat": str(sess.get("name") or name), "no_auto_relaunch": val, "source": src or "default"}

    def set_seat_no_auto_relaunch(self, name: str, enabled: bool | None) -> dict[str, Any]:
        from .pins import seat_no_auto_relaunch

        sess = self.store.find_session(name)
        if not sess:
            raise ValueError(f"Seat not found: {name}")
        if enabled is None:
            sess.pop("no_auto_relaunch", None)
        else:
            sess["no_auto_relaunch"] = bool(enabled)
        val, src = seat_no_auto_relaunch(sess)
        return {"ok": True, "seat": str(sess.get("name") or name), "no_auto_relaunch": val, "source": src or "default"}

    def get_orphan_auto_relaunch(self) -> str:
        return str(getattr(self, "_demo_orphan_auto_relaunch", "on"))

    def set_orphan_auto_relaunch(self, mode: str) -> dict[str, Any]:
        clean = str(mode or "").strip().lower() if isinstance(mode, str) else ""
        if clean not in ("report-only", "on"):
            raise ValueError(f"orphan_auto_relaunch must be 'report-only' or 'on', got {mode!r}")
        self._demo_orphan_auto_relaunch = clean
        return {"ok": True, "orphan_auto_relaunch": clean}

    def get_chief_self_heal(self) -> str:
        from .config import CHIEF_SELF_HEAL_DEFAULT

        return str(getattr(self, "_demo_chief_self_heal", CHIEF_SELF_HEAL_DEFAULT))

    def set_chief_self_heal(self, mode: str) -> dict[str, Any]:
        clean = str(mode or "").strip().lower() if isinstance(mode, str) else ""
        if clean not in ("off", "on"):
            raise ValueError(f"chief_self_heal must be 'off' or 'on', got {mode!r}")
        self._demo_chief_self_heal = clean
        return {"ok": True, "chief_self_heal": clean}

    # -- Briefs & project pauses ------------------------------------------
    def list_briefs(
        self,
        *,
        status: str | None = None,
        project: str | None = None,
        session: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        return self.store.list_briefs(status=status, project=project, session=session, kind=kind)

    def reconcile_stale_briefs(
        self,
        *,
        live_sessions: list[dict[str, Any]] | None = None,
        parked_sessions: list[dict[str, Any]] | None = None,
        peer_session_names: set[str] | None = None,
        self_node_id: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        # In-memory fixture briefs stay deterministic on the demo clock (never write disk).
        return {"updated": 0, "superseded_ids": []}

    def annotate_briefs(
        self,
        briefs_list: list[dict[str, Any]],
        *,
        live_sessions: list[dict[str, Any]] | None = None,
        parked_sessions: list[dict[str, Any]] | None = None,
        project_pauses: dict[str, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        # Delegates directly to the real fleetd.briefs.annotate_briefs with deterministic demo clock `now`!
        return _real_annotate_briefs(
            briefs_list,
            live_sessions=live_sessions if live_sessions is not None else self.store.list_sessions(),
            parked_sessions=parked_sessions if parked_sessions is not None else self.store.list_parked_sessions(),
            project_pauses=project_pauses if project_pauses is not None else self.store.get_project_pauses(),
            now=self.store.now_epoch(),
        )

    def get_brief(self, bid: str) -> dict[str, Any] | None:
        return self.store.get_brief(bid)

    def post_brief(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.post_brief(
            session=str(kwargs.get("session") or "unknown"),
            title=str(kwargs.get("title") or ""),
            summary=str(kwargs.get("summary") or ""),
            po_link=kwargs.get("po_link"),
            project=kwargs.get("project"),
            options=list(kwargs.get("options") or []),
            choices=kwargs.get("choices") if isinstance(kwargs.get("choices"), list) else None,
            refs=kwargs.get("refs") if isinstance(kwargs.get("refs"), list) else None,
            kind=kwargs.get("kind"),
            passkey_required=bool(kwargs.get("passkey_required", False)),
            replace_previous=bool(kwargs.get("replace_previous", True)),
        )

    def resolve_brief(self, bid: str, **kwargs: Any) -> dict[str, Any]:
        # FleetHTTPServer.handle_client already delivers the formatted reply via send_message().
        rb = str(kwargs.get("resolved_by") or "owner").strip()
        if is_owner_alias(rb):
            rb = "owner"
        status, res = self.store.resolve_brief(
            bid,
            answer=str(kwargs.get("answer") or ""),
            chosen_option=str(kwargs.get("chosen_option") or ""),
            resolution_note=str(kwargs.get("resolution_note") or ""),
            resolved_by=rb,
            deliver=False,
        )
        if status >= 400:
            raise ValueError(str(res.get("error") or f"Failed to resolve brief ({status})"))
        return res["brief"]

    def reopen_brief(self, bid: str) -> dict[str, Any]:
        status, res = self.store.reopen_brief(bid)
        if status >= 400:
            raise ValueError(str(res.get("error") or f"Failed to reopen brief ({status})"))
        return res["brief"]

    def load_project_pauses(self) -> dict[str, dict[str, Any]]:
        return self.store.get_project_pauses()

    def set_project_pause(self, slug: str, paused: bool, *, reason: str = "", by: str = "") -> dict[str, Any]:
        clean_by = str(by or "").strip()
        if clean_by and is_owner_alias(clean_by):
            clean_by = "owner"
        return self.store.set_project_pause(slug, paused, reason=reason, by=clean_by)

    # -- Proposals --------------------------------------------------------
    def approve_proposal(self, pid: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.approve_proposal(pid, overrides=kwargs.get("overrides") or {})

    def reject_proposal(self, pid: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.reject_proposal(pid, reason=str(kwargs.get("reason") or ""))

    # -- Vault ------------------------------------------------------------
    def collect_vault_state(self, force_refresh: bool = False) -> dict[str, Any]:
        return self.store.get_vault()

    def get_vault_approval_challenge(self, vid: str, *, action: str) -> dict[str, Any]:
        _status, res = self.store.vault_challenge(vid, action=action)
        return res

    def verify_vault_approval_proof(
        self,
        vid: str,
        action: str,
        proof: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
    ) -> dict[str, Any]:
        if str(proof.get("action") or "").strip().lower() != action:
            raise ValueError(f"Proof action must be '{action}'")
        if not proof.get("simulated"):
            raise ValueError("Demo Vault accepts simulated proofs only")
        return {
            "ok": True,
            "simulated": True,
            "credential_id": str(proof.get("credentialId") or "passkey-iphone"),
        }

    def approve_vault_request(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.store.vault_approve(vid, proof=proof)

    def deny_vault_request(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.store.vault_deny(vid, proof=proof)

    def freeze_vault(self, *, reason: str | None = None) -> dict[str, Any]:
        return self.store.vault_freeze(reason=reason)

    def unfreeze_vault(self) -> dict[str, Any]:
        return self.store.vault_unfreeze()

    def turn_agent_mode_off(self) -> dict[str, Any]:
        return self.store.vault_agent_mode_off()

    def turn_agent_mode_on(self) -> dict[str, Any]:
        return self.store.vault_agent_mode_on()

    def collect_vault_audit(self, limit: int = 50, verify: bool = True) -> dict[str, Any]:
        v = self.store.get_vault()
        lim = max(1, int(limit or 50))
        stored_audit = [e for e in (v.get("audit") or []) if isinstance(e, dict)]
        if stored_audit:
            entries = [
                {k: val for k, val in e.items() if k not in ("mac", "prev")}
                for e in stored_audit[:lim]
            ]
        else:
            hist = list(v.get("history") or [])
            entries = []
            for idx, h in enumerate(hist[:lim], start=1):
                if not isinstance(h, dict):
                    continue
                entries.append(
                    {
                        "seq": idx,
                        "ts": str(h.get("decidedAt") or h.get("createdAt") or ""),
                        "actor": str(h.get("decidedBy") or h.get("requestedBy") or "owner"),
                        "action": str(h.get("kind") or "approve"),
                        "result": "ok" if str(h.get("status") or "done").lower() == "done" else str(h.get("status") or "ok"),
                        "keys": [str(h["keyName"])] if h.get("keyName") else [],
                        "destination": str(h.get("destination") or ""),
                        "detail": str(h.get("result") or h.get("summary") or ""),
                    }
                )
        stored_ver = v.get("audit_verified") if isinstance(v.get("audit_verified"), dict) else {"ok": True, "message": "audit log intact"}
        ver = stored_ver if verify else None
        return {
            "ok": True,
            "installed": bool(v.get("installed", v.get("available", True))),
            "install_hint": str(v.get("install_hint") or ""),
            "available": bool(v.get("available", True)),
            "entries": entries,
            "audit": entries,
            "verified": ver,
            "audit_verified": ver,
        }

    # -- Accounts, usage, settings, misc ----------------------------------
    def set_account_enabled(self, aid: str, enabled: bool, **kwargs: Any) -> dict[str, Any]:
        return self.store.toggle_account(aid, enabled)

    def set_browser_account(self, account: Any, **kwargs: Any) -> dict[str, Any]:
        return self.store.set_browser_account(account)

    def probe_all_accounts(self, account: str | None = None) -> dict[str, Any]:
        return {"ok": True, "probed": True, "demo": True}

    def set_auto_relaunch_on_boot(self, enabled: bool) -> dict[str, Any]:
        return self.store.set_auto_relaunch(enabled)

    def agent_browser_status(self, *, log_limit: int = 80) -> dict[str, Any]:
        st = self.store.build_state_payload(port=self.port)
        return st.get("agent_browser") or {"running": False, "mode": "hidden", "tabs": [], "tab_count": 0}

    def start_agent_browser(self) -> dict[str, Any]:
        return self.store.agent_browser_action("start")

    def restart_agent_browser(self) -> dict[str, Any]:
        return self.store.agent_browser_action("restart")

    def show_agent_browser(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.agent_browser_action("show")

    def hide_agent_browser(self) -> dict[str, Any]:
        return self.store.agent_browser_action("hide")

    # -- One Tap Deck tab (FleetBackend seam) --
    def tap_pending(self, owner_token: str = "") -> dict[str, Any]:
        return self.store.onetap_pending()

    def tap_action(self, action: str, data: dict[str, Any], owner_token: str = "") -> tuple[int, dict[str, Any]]:
        return self.store.onetap_action(action, data if isinstance(data, dict) else {})

    def get_bug_reports_payload(self, *, limit: int = 100) -> dict[str, Any]:
        st = self.store.build_state_payload(port=self.port)
        return st.get("bug_reports") or {"apps": {}, "reports": [], "unread_count": 0}

    def poll_bug_inboxes(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.poll_bugs()

    def record_bug_triage(self, app_id: str, rid: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.triage_bug(
            app_id,
            rid,
            status=str(kwargs.get("status") or ""),
            note=str(kwargs.get("note") or ""),
        )

    def test_iterm_tab(self, interactive: bool = True) -> tuple[bool, str]:
        return True, "Demo mode: iTerm2 tab check simulated (no real terminal opened)."

    def run_doctor(self, port: int) -> dict[str, Any]:
        return {
            "ok": True,
            "demo": True,
            "port": port,
            "checks": [
                {"name": "isolation", "ok": True, "detail": "In-memory backend; zero live PTY, Keychain, or Tailscale access."},
            ],
        }

    # -- WebAuthn & trusted devices ---------------------------------------
    def has_registered_passkeys(self) -> bool:
        return self.store.has_passkeys()

    def list_passkeys_public(self) -> list[dict[str, Any]]:
        st = self.store.build_state_payload(port=self.port)
        return list((st.get("security") or {}).get("passkeys") or [])

    def consume_step_up_proof(self, proof: str | None) -> bool:
        return self.store.consume_step_up_proof(proof)

    def consume_step_up_proof_detail(
        self,
        proof: str | None,
        *,
        expected_action: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, str | None]:
        if self.store.consume_step_up_proof(proof):
            return {"action": str(expected_action or ""), "credential_id": "demo-passkey"}, None, str(expected_action or "")
        return None, "missing_or_expired", None

    def begin_registration(self, rp_id: str, *, user_name: str = "owner") -> dict[str, Any]:
        return {"simulated": True, "challenge": "demo-reg-challenge", "rp": {"name": "Fleet Demo", "id": rp_id}}

    def finish_registration(
        self,
        credential: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
        label: str = "",
    ) -> dict[str, Any]:
        return self.store.webauthn_register_verify(label)

    def begin_assertion(self, rp_id: str, *, action: str = "high_impact") -> dict[str, Any]:
        return self.store.webauthn_assert_options(action)

    def finish_assertion(
        self,
        credential: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
    ) -> dict[str, Any]:
        return self.store.webauthn_assert_verify()

    def revoke_passkey(self, cred_id: str) -> bool:
        return bool(self.store.webauthn_revoke(cred_id))

    def enroll_device(self, stable_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.store.device_enroll(
            stable_id,
            label=str(kwargs.get("label") or ""),
            os_name=str(kwargs.get("os_name") or ""),
        )

    def revoke_device(self, stable_id: str) -> dict[str, Any]:
        return self.store.device_revoke(stable_id)

    def load_trusted_devices(self) -> dict[str, Any]:
        st = self.store.build_state_payload(port=self.port)
        td = (st.get("security") or {}).get("trusted_devices")
        return dict(td) if isinstance(td, dict) else {"enrolled": [], "pending": []}

    def list_workspaces(self) -> list[str]:
        st = self.store.build_state_payload(port=self.port)
        ws = st.get("workspaces")
        if isinstance(ws, list):
            return list(ws)
        return [] if (self.store.film_mode and not self.store.allow_po_refs) else ["/workspace/studio"]

    # -- In-memory file uploads (zero disk I/O, zero real destinations, zero chief-of-staff messages) --
    def default_upload_destination(self) -> str:
        return self.store.upload_default_destination()

    def list_upload_state(self) -> dict[str, Any]:
        return self.store.upload_list_state()

    def get_upload_status(self, upload_id: str) -> dict[str, Any]:
        return self.store.upload_get_status(upload_id)

    def init_upload(self, **kwargs: Any) -> dict[str, Any]:
        try:
            return self.store.upload_init(
                destination=kwargs.get("destination"),
                filename=str(kwargs.get("filename") or ""),
                size=int(kwargs.get("size") or 0),
                last_modified_ms=kwargs.get("last_modified_ms"),
                subfolder=str(kwargs.get("subfolder") or ""),
                date_str=kwargs.get("date_str") or None,
            )
        except DemoInsufficientDiskError as e:
            from .uploads import InsufficientDiskError

            raise InsufficientDiskError(str(e)) from e

    def write_upload_chunk(self, upload_id: str, offset: int, chunk: bytes) -> dict[str, Any]:
        try:
            return self.store.upload_write_chunk(upload_id, offset, chunk)
        except DemoInsufficientDiskError as e:
            from .uploads import InsufficientDiskError

            raise InsufficientDiskError(str(e)) from e

    def complete_upload(self, upload_id: str, *, client_sha256: str | None = None) -> dict[str, Any]:
        return self.store.upload_complete(upload_id, client_sha256=client_sha256)

    def cancel_upload(self, upload_id: str) -> dict[str, Any]:
        return self.store.upload_cancel(upload_id)

    def notify_upload_batch(self, dest_dir: str, files: list[dict[str, Any]]) -> dict[str, Any]:
        return self.store.upload_notify_batch(dest_dir, files)
