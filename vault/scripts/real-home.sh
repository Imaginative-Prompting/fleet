# Read by the scripts that change what is installed, before they do anything.
# macOS has one Vault per user, whatever $HOME says: launchd knows it by name, and Vault finds its store through the
# user database. With another $HOME an install would look like a first one, stop the real Vault, and start a build
# that can't open its keys. To try Vault without touching yours, use VAULT_TEST_HOME (scripts/e2e.sh), another user
# account, or a virtual machine.
REAL_HOME=$(eval "print -r -- ~$(id -un)")
if [[ ${HOME:A} != ${REAL_HOME:A} || -n ${VAULT_TEST_HOME:-} ]]; then
  print -u2 "Nothing was changed. This script works on the Vault of $(id -un), so HOME must be $REAL_HOME (it is $HOME) and VAULT_TEST_HOME must not be set."
  exit 1
fi
