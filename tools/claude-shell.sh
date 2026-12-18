# Source from ~/.bashrc. Inside the leashed tree, `claude` runs with its own
# config dir (.claude-home): no global CLAUDE.md, MCPs, hooks, skills or plugins.
# The scope hooks get the engagement's scope.yaml when started inside one,
# else the union of active/ that the enforcer writes.
# Set LEASHED_HOME to the checkout and LEASHED_DATA to the data directory.
claude() {
  local bb="${LEASHED_HOME:-$HOME/leashed}"
  local data="${LEASHED_DATA:-$bb/data}"
  case "$PWD/" in
    "$bb"/*)
      local scope="$data/enforcer/active-scope.yaml"
      [[ "$PWD/" =~ ^$bb/engagements/([^/]+)/ && -f "$bb/engagements/${BASH_REMATCH[1]}/scope.yaml" ]] \
        && scope="$bb/engagements/${BASH_REMATCH[1]}/scope.yaml"
      CLAUDE_CONFIG_DIR="$bb/.claude-home" LEASHED_SCOPE="$scope" command claude "$@" ;;
    *) command claude "$@" ;;
  esac
}
