"""Injectable backend abstraction for FleetHTTPServer (LiveBackend + DemoBackend seam).

LiveBackend delegates every call through module-level attributes on `fleetd.server`
so existing `patch.object(server, ...)` unit tests remain 100% compatible without churn.
Demo mode (`--demo <fixture>`) runs the exact same `FleetHTTPServer` and route handlers
over `DemoBackend`, ensuring every server route change flows into `--demo` automatically.
"""
from __future__ import annotations

from typing import Any


class FleetBackend:
    """Base protocol/interface for FleetHTTPServer I/O seams."""

    is_demo: bool = False

    def health_payload(self, port: int) -> dict[str, Any]:
        return {"ok": True, "port": port}

    def provider_meta(self, port: int) -> dict[str, Any] | None:
        return None

    def handle_demo_route(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body_json: dict[str, Any],
        port: int,
    ) -> tuple[int, dict[str, Any], bool] | None:
        return None

    def guard_response_bytes(self, path: str, raw_bytes: bytes) -> bytes:
        return raw_bytes

    def is_clock_paused(self) -> bool:
        return True

    def clock_signature(self) -> Any:
        return None

    # -- One Tap Deck tab defaults (overridden by LiveBackend and DemoBackend) --
    def tap_pending(self, owner_token: str = "") -> dict[str, Any]:
        return {"available": False, "count": 0, "next": None, "requests": []}

    def tap_action(self, action: str, data: dict[str, Any], owner_token: str = "") -> tuple[int, dict[str, Any]]:
        return 503, {"error": "One Tap service is unavailable."}

    def turn_agent_mode_on(self) -> dict[str, Any]:
        raise ValueError("Vault Agent Mode on is unavailable in this backend.")

    def collect_vault_audit(self, limit: int = 50, verify: bool = True) -> dict[str, Any]:
        return {
            "ok": True,
            "installed": False,
            "install_hint": "",
            "available": False,
            "entries": [],
            "audit": [],
            "verified": {"ok": False, "message": "Audit unavailable in this backend."},
            "audit_verified": {"ok": False, "message": "Audit unavailable in this backend."},
        }

    def collect_vault_passkeys(self, force_refresh: bool = False) -> dict[str, Any]:
        return {"known": False, "passkeys": []}

    def check_passkey_rp_match(self, rp_id: str, *, https_dns: str | None = None) -> tuple[bool, str | None]:
        return True, None

    # -- File uploads (overridden by LiveBackend and DemoBackend) --
    def default_upload_destination(self) -> str:
        return "inbox"

    def list_upload_state(self) -> dict[str, Any]:
        return {
            "ok": True,
            "today": "",
            "chunk_size": 4 * 1024 * 1024,
            "max_chunk_bytes": 16 * 1024 * 1024,
            "default_destination": "inbox",
            "destinations": [],
            "disk": None,
            "active": [],
            "recent": [],
        }

    def get_upload_status(self, upload_id: str) -> dict[str, Any]:
        raise FileNotFoundError(f"Upload not found: {upload_id}")

    def init_upload(self, **kwargs: Any) -> dict[str, Any]:
        raise ValueError("Uploads are unavailable in this backend.")

    def write_upload_chunk(self, upload_id: str, offset: int, chunk: bytes) -> dict[str, Any]:
        raise FileNotFoundError(f"Upload not found: {upload_id}")

    def complete_upload(self, upload_id: str, *, client_sha256: str | None = None) -> dict[str, Any]:
        raise FileNotFoundError(f"Upload not found: {upload_id}")

    def cancel_upload(self, upload_id: str) -> dict[str, Any]:
        return {"ok": True, "upload_id": upload_id, "cancelled": False}

    def notify_upload_batch(self, dest_dir: str, files: list[dict[str, Any]]) -> dict[str, Any]:
        return {"ok": True, "notified": False}

    # -- Verified owner send log (overridden by LiveBackend and DemoBackend) --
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
        return {}

    def list_owner_sends(self, session: str, *, limit: int = 50) -> list[dict[str, Any]]:
        return []

    def relaunch_seat_in_place(self, name: str, **kwargs: Any) -> dict[str, Any]:
        raise NotImplementedError("relaunch_seat_in_place not implemented")

    def get_seat_no_auto_relaunch(self, name: str) -> dict[str, Any]:
        raise NotImplementedError("get_seat_no_auto_relaunch not implemented")

    def set_seat_no_auto_relaunch(self, name: str, enabled: bool | None) -> dict[str, Any]:
        raise NotImplementedError("set_seat_no_auto_relaunch not implemented")

    def get_orphan_auto_relaunch(self) -> str:
        raise NotImplementedError("get_orphan_auto_relaunch not implemented")

    def set_orphan_auto_relaunch(self, mode: str) -> dict[str, Any]:
        raise NotImplementedError("set_orphan_auto_relaunch not implemented")

    def get_chief_self_heal(self) -> str:
        raise NotImplementedError("get_chief_self_heal not implemented")

    def set_chief_self_heal(self, mode: str) -> dict[str, Any]:
        raise NotImplementedError("set_chief_self_heal not implemented")


class LiveBackend(FleetBackend):
    """Default production backend delegating to live `fleetd.server` module functions."""

    is_demo: bool = False

    def _srv(self) -> Any:
        from . import server as _srv

        return _srv

    # -- State & sessions -------------------------------------------------
    def build_state_payload(self, force_usage_refresh: bool = False) -> dict[str, Any]:
        return self._srv().build_state_payload(force_usage_refresh)

    def list_sessions(self) -> list[dict[str, Any]]:
        return self._srv().list_sessions()

    def list_parked_sessions(self, live_sessions: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        return self._srv().list_parked_sessions(live_sessions=live_sessions)

    def find_session(self, name: str) -> dict[str, Any] | None:
        return self._srv().find_session(name)

    def find_exact_session(self, name: str) -> dict[str, Any] | None:
        return self._srv().find_exact_session(name)

    def get_self_node(self) -> dict[str, Any]:
        return self._srv().get_self_node()

    def list_peers(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        return self._srv().list_peers(enabled_only=enabled_only)

    def get_peer(self, node_id: str) -> dict[str, Any] | None:
        return self._srv().get_peer(node_id)

    # -- Session actions & inspection -------------------------------------
    def peek_session(self, name: str, lines: int = 80) -> dict[str, Any]:
        return self._srv().peek_session(name, lines)

    def read_chat_messages(self, sess: dict[str, Any], limit: int = 45) -> list[dict[str, Any]]:
        return self._srv().read_chat_messages(sess, limit)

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
        return self._srv().record_owner_send(
            session,
            text,
            source=source,
            brief=brief,
            at_ms=at_ms,
            sent_at=sent_at,
            client_msg_id=client_msg_id,
        )

    def list_owner_sends(self, session: str, *, limit: int = 50) -> list[dict[str, Any]]:
        return self._srv().list_owner_sends(session, limit=limit)

    def send_message(
        self,
        name: str,
        message: str,
        sender: str = "owner",
        interrupt: bool = False,
        *,
        sender_cwd: str | None = None,
    ) -> dict[str, Any]:
        if sender_cwd is not None:
            return self._srv().send_message(name, message, sender, interrupt, sender_cwd=sender_cwd)
        return self._srv().send_message(name, message, sender, interrupt)

    def interrupt_session(self, name: str) -> dict[str, Any]:
        return self._srv().interrupt_session(name)

    def stop_bg_procs(self, sess: dict[str, Any], target_pids: Any = None) -> dict[str, Any]:
        root_pid = sess.get("child_pid") or sess.get("host_pid")
        return self._srv().stop_bg_procs_for_root(root_pid, target_pids)

    def park_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().park_session(name, **kwargs)

    def reopen_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().reopen_session(name, **kwargs)

    def handoff_session(self, name: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().handoff_session(name, **kwargs)

    def spawn_session(self, **kwargs: Any) -> dict[str, Any]:
        kwargs.pop("node", None)
        return self._srv().spawn_session(**kwargs)

    def set_session_paused(self, name: str, paused: bool) -> dict[str, Any]:
        return self._srv().set_session_paused(name, paused)

    def set_session_needs_tags(self, name: str, needs_tags: list[str], **kwargs: Any) -> dict[str, Any]:
        return self._srv().set_session_needs_tags(name, needs_tags, **kwargs)

    def list_unstarted_manifest_sessions(
        self, live_sessions: list[dict[str, Any]] | None = None, *, include_paused: bool = False
    ) -> list[dict[str, Any]]:
        return self._srv().list_unstarted_manifest_sessions(live_sessions, include_paused=include_paused)

    def relaunch_manifest(self, **kwargs: Any) -> dict[str, Any]:
        return self._srv().relaunch_manifest(**kwargs)

    def relaunch_seat_in_place(self, name: str, **kwargs: Any) -> dict[str, Any]:
        from . import pins as _pins

        return _pins.relaunch_seat_in_place(name, **kwargs)

    def get_seat_no_auto_relaunch(self, name: str) -> dict[str, Any]:
        from . import pins as _pins

        return _pins.get_seat_no_auto_relaunch(name)

    def set_seat_no_auto_relaunch(self, name: str, enabled: bool | None) -> dict[str, Any]:
        from . import pins as _pins

        return _pins.set_seat_no_auto_relaunch(name, enabled)

    def get_orphan_auto_relaunch(self) -> str:
        from . import config as _cfg

        return _cfg.get_orphan_auto_relaunch()

    def set_orphan_auto_relaunch(self, mode: str) -> dict[str, Any]:
        from . import config as _cfg

        return _cfg.set_orphan_auto_relaunch(mode)

    def get_chief_self_heal(self) -> str:
        from . import config as _cfg

        return _cfg.get_chief_self_heal()

    def set_chief_self_heal(self, mode: str) -> dict[str, Any]:
        from . import config as _cfg

        return _cfg.set_chief_self_heal(mode)

    # -- Briefs & project pauses ------------------------------------------
    def list_briefs(
        self,
        *,
        status: str | None = None,
        project: str | None = None,
        session: str | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        return self._srv().list_briefs(status=status, project=project, session=session, kind=kind)

    def reconcile_stale_briefs(
        self,
        *,
        live_sessions: list[dict[str, Any]] | None = None,
        parked_sessions: list[dict[str, Any]] | None = None,
        peer_session_names: set[str] | None = None,
        self_node_id: str | None = None,
        persist: bool = True,
    ) -> dict[str, Any]:
        return self._srv().reconcile_stale_briefs(
            live_sessions=live_sessions,
            parked_sessions=parked_sessions,
            peer_session_names=peer_session_names,
            self_node_id=self_node_id,
            persist=persist,
        )

    def annotate_briefs(
        self,
        briefs_list: list[dict[str, Any]],
        *,
        live_sessions: list[dict[str, Any]] | None = None,
        parked_sessions: list[dict[str, Any]] | None = None,
        project_pauses: dict[str, dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        return self._srv().annotate_briefs(
            briefs_list,
            live_sessions=live_sessions,
            parked_sessions=parked_sessions,
            project_pauses=project_pauses,
        )

    def get_brief(self, bid: str) -> dict[str, Any] | None:
        return self._srv().get_brief(bid)

    def post_brief(self, **kwargs: Any) -> dict[str, Any]:
        return self._srv().post_brief(**kwargs)

    def resolve_brief(self, bid: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().resolve_brief(bid, **kwargs)

    def reopen_brief(self, bid: str) -> dict[str, Any]:
        return self._srv().reopen_brief(bid)

    def load_project_pauses(self) -> dict[str, dict[str, Any]]:
        return self._srv().load_project_pauses()

    def set_project_pause(self, slug: str, paused: bool, *, reason: str = "", by: str = "") -> dict[str, Any]:
        return self._srv().set_project_pause(slug, paused, reason=reason, by=by)

    # -- Proposals --------------------------------------------------------
    def approve_proposal(self, pid: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().approve_proposal(pid, **kwargs)

    def reject_proposal(self, pid: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().reject_proposal(pid, **kwargs)

    # -- Vault ------------------------------------------------------------
    def collect_vault_state(self, force_refresh: bool = False) -> dict[str, Any]:
        return self._srv().collect_vault_state(force_refresh)

    def get_vault_approval_challenge(self, vid: str, *, action: str) -> dict[str, Any]:
        return self._srv().get_vault_approval_challenge(vid, action=action)

    def verify_vault_approval_proof(
        self,
        vid: str,
        action: str,
        proof: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
    ) -> dict[str, Any]:
        srv = self._srv()
        if str(proof.get("action") or "").strip().lower() != action:
            raise ValueError(f"Proof action must be '{action}'")
        if proof.get("simulated"):
            raise ValueError("Simulated passkey proofs are not accepted on live Fleet")
        expected_chal = srv.compute_vault_approval_challenge(
            vid,
            str(proof.get("summarySha256") or ""),
            str(proof.get("nonce") or ""),
            action=action,
        )
        return srv.verify_bound_assertion(
            proof,
            expected_rp_id=expected_rp_id,
            expected_origins=expected_origins,
            expected_challenge=expected_chal,
        )

    def approve_vault_request(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._srv().approve_vault_request(vid, proof=proof)

    def deny_vault_request(self, vid: str, *, proof: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._srv().deny_vault_request(vid, proof=proof)

    def freeze_vault(self, *, reason: str | None = None) -> dict[str, Any]:
        return self._srv().freeze_vault(reason=reason)

    def unfreeze_vault(self) -> dict[str, Any]:
        return self._srv().unfreeze_vault()

    def turn_agent_mode_on(self) -> dict[str, Any]:
        return self._srv().turn_agent_mode_on()

    def turn_agent_mode_off(self) -> dict[str, Any]:
        return self._srv().turn_agent_mode_off()

    def collect_vault_audit(self, limit: int = 50, verify: bool = True) -> dict[str, Any]:
        return self._srv().collect_vault_audit(limit=limit, verify=verify)

    def collect_vault_passkeys(self, force_refresh: bool = False) -> dict[str, Any]:
        return self._srv().collect_vault_passkeys(force_refresh=force_refresh)

    # -- Accounts, usage, settings, misc ----------------------------------
    def set_account_enabled(self, aid: str, enabled: bool, **kwargs: Any) -> dict[str, Any]:
        return self._srv().set_account_enabled(aid, enabled, **kwargs)

    def set_browser_account(self, account: Any, **kwargs: Any) -> dict[str, Any]:
        return self._srv().set_browser_account(account, **kwargs)

    def probe_all_accounts(self, account: str | None = None) -> dict[str, Any]:
        return self._srv().probe_all_accounts(account)

    def set_auto_relaunch_on_boot(self, enabled: bool) -> dict[str, Any]:
        return self._srv().set_auto_relaunch_on_boot(enabled)

    def agent_browser_status(self, *, log_limit: int = 80) -> dict[str, Any]:
        return self._srv().agent_browser_status(log_limit=log_limit)

    def start_agent_browser(self) -> dict[str, Any]:
        return self._srv().start_agent_browser()

    def restart_agent_browser(self) -> dict[str, Any]:
        return self._srv().restart_agent_browser()

    def show_agent_browser(self, *, for_owner: str = "", **compat_kwargs: Any) -> dict[str, Any]:
        return self._srv().show_agent_browser(for_owner=for_owner, **compat_kwargs)

    def hide_agent_browser(self) -> dict[str, Any]:
        return self._srv().hide_agent_browser()

    def tap_pending(self, owner_token: str = "") -> dict[str, Any]:
        return self._srv().tap_relay_pending(owner_token)

    def tap_action(self, action: str, data: dict[str, Any], owner_token: str = "") -> tuple[int, dict[str, Any]]:
        return self._srv().tap_relay_action(action, data, owner_token)

    def get_bug_reports_payload(self, *, limit: int = 100) -> dict[str, Any]:
        return self._srv().get_bug_reports_payload(limit=limit)

    def poll_bug_inboxes(self, **kwargs: Any) -> dict[str, Any]:
        return self._srv().poll_bug_inboxes(**kwargs)

    def record_bug_triage(self, app_id: str, rid: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().record_bug_triage(app_id, rid, **kwargs)

    def test_iterm_tab(self, interactive: bool = True) -> tuple[bool, str]:
        return self._srv().test_iterm_tab(interactive)

    def run_doctor(self, port: int) -> dict[str, Any]:
        from .trip import run_doctor as _run_doctor

        return _run_doctor(port)

    # -- WebAuthn & trusted devices ---------------------------------------
    def has_registered_passkeys(self) -> bool:
        return self._srv().has_registered_passkeys()

    def list_passkeys_public(self) -> list[dict[str, Any]]:
        return self._srv().list_passkeys_public()

    def check_passkey_rp_match(self, rp_id: str, *, https_dns: str | None = None) -> tuple[bool, str | None]:
        return self._srv().check_passkey_rp_match(rp_id, https_dns=https_dns)

    def consume_step_up_proof(self, proof: str | None) -> bool:
        return self._srv().consume_step_up_proof(proof)

    def consume_step_up_proof_detail(
        self,
        proof: str | None,
        *,
        expected_action: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None, str | None]:
        return self._srv().consume_step_up_proof_detail(proof, expected_action=expected_action)

    def begin_registration(self, rp_id: str, *, user_name: str = "owner") -> dict[str, Any]:
        return self._srv().begin_registration(rp_id, user_name=user_name)

    def finish_registration(
        self,
        credential: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
        label: str = "",
    ) -> dict[str, Any]:
        if isinstance(credential, dict) and (
            credential.get("simulated")
            or (isinstance(credential.get("response"), dict) and credential["response"].get("simulated"))
        ):
            raise ValueError("Simulated passkey credentials are not accepted on live Fleet")
        return self._srv().finish_registration(
            credential,
            expected_rp_id=expected_rp_id,
            expected_origins=expected_origins,
            label=label,
        )

    def begin_assertion(self, rp_id: str, *, action: str = "high_impact") -> dict[str, Any]:
        return self._srv().begin_assertion(rp_id, action=action)

    def finish_assertion(
        self,
        credential: dict[str, Any],
        *,
        expected_rp_id: str,
        expected_origins: set[str],
    ) -> dict[str, Any]:
        if isinstance(credential, dict) and (
            credential.get("simulated")
            or (isinstance(credential.get("response"), dict) and credential["response"].get("simulated"))
        ):
            raise ValueError("Simulated passkey credentials are not accepted on live Fleet")
        return self._srv().finish_assertion(
            credential,
            expected_rp_id=expected_rp_id,
            expected_origins=expected_origins,
        )

    def revoke_passkey(self, cred_id: str) -> bool:
        return self._srv().revoke_passkey(cred_id)

    def enroll_device(self, stable_id: str, **kwargs: Any) -> dict[str, Any]:
        return self._srv().enroll_device(stable_id, **kwargs)

    def revoke_device(self, stable_id: str) -> dict[str, Any]:
        return self._srv().revoke_device(stable_id)

    def load_trusted_devices(self) -> dict[str, Any]:
        return self._srv().load_trusted_devices()

    def list_workspaces(self) -> list[str]:
        return self._srv().list_workspaces()

    # -- File uploads -----------------------------------------------------
    def default_upload_destination(self) -> str:
        return self._srv().default_upload_destination()

    def list_upload_state(self) -> dict[str, Any]:
        return self._srv().list_upload_state()

    def get_upload_status(self, upload_id: str) -> dict[str, Any]:
        return self._srv().get_upload_status(upload_id)

    def init_upload(self, **kwargs: Any) -> dict[str, Any]:
        return self._srv().init_upload(**kwargs)

    def write_upload_chunk(self, upload_id: str, offset: int, chunk: bytes) -> dict[str, Any]:
        return self._srv().write_upload_chunk(upload_id, offset, chunk)

    def complete_upload(self, upload_id: str, *, client_sha256: str | None = None) -> dict[str, Any]:
        return self._srv().complete_upload(upload_id, client_sha256=client_sha256)

    def cancel_upload(self, upload_id: str) -> dict[str, Any]:
        return self._srv().cancel_upload(upload_id)

    def notify_upload_batch(self, dest_dir: str, files: list[dict[str, Any]]) -> dict[str, Any]:
        return self._srv().notify_upload_batch(dest_dir, files)
