# Sourced first by the test scripts that change the system they run on: they run as root, add a
# user, write under /srv and /home, and start sshd. They go ahead only where a test/*-in-docker.sh
# wrapper has written the marker below, inside the throwaway container it starts.

# The file the wrappers write, and what it says.
SANDBOX_MARKER=/run/git-reflector-test-sandbox
SANDBOX_TEXT="git-reflector test sandbox: this system may be changed and thrown away"

if [ "$(cat "$SANDBOX_MARKER" 2>/dev/null)" != "$SANDBOX_TEXT" ]; then
  echo "refusing to run: $(basename "$0") changes the system it runs on (users, /srv, /home, sshd)," >&2
  echo "so it runs only in the throwaway container test/*-in-docker.sh starts." >&2
  exit 2
fi
