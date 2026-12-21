#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
SOURCE_DIR="${AI_SKILLS_AGENTS_DIR:-${REPO_ROOT}/.codex/agents}"
CODEX_HOME_DIR="${CODEX_HOME:-${HOME}/.codex}"
DEST_DIR="${CODEX_HOME_DIR}/agents"
DRY_RUN=false
CHECK=false

usage() {
  cat <<'EOF'
Usage: utils/link-codex-agents.sh [--dry-run]
       utils/link-codex-agents.sh --check [ROLE ...]

Create or update one symlink in $CODEX_HOME/agents for every standalone TOML
custom agent under the repository .codex/agents directory.

Existing real files and directories are never replaced. README files and the
analysis profile settings are not installed.

--check validates definitions and personal links offline without changing them.
Pass role names without .toml to check a subset. Runtime availability requires
an authorized assignment from the actual case session.

Environment variables:
  AI_SKILLS_AGENTS_DIR  Override the source custom-agent directory.
  CODEX_HOME            Override the Codex home directory.
  PYTHON_BIN            Python 3.11+ executable for --check.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      ;;
    --check)
      if [[ "${DRY_RUN}" == true ]]; then
        usage >&2
        exit 2
      fi
      CHECK=true
      shift
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [[ ! -d "${SOURCE_DIR}" ]]; then
  printf 'Custom-agent directory not found: %s\n' "${SOURCE_DIR}" >&2
  exit 1
fi
# Keep logical absolute paths so existing owned retired links still match.
SOURCE_DIR="$(cd -- "${SOURCE_DIR}" && pwd)"

if [[ "${CHECK}" == true ]]; then
  python_bin="${REPO_ROOT}/.venv/bin/python"
  [[ -x "${python_bin}" ]] || python_bin=python3
  exec "${PYTHON_BIN:-${python_bin}}" -I -B - "${SOURCE_DIR}" "${DEST_DIR}" "$@" <<'PY'
from pathlib import Path
import re
import sys

if sys.version_info < (3, 11):
    sys.exit("Set PYTHON_BIN to Python 3.11+ for --check.")
import tomllib

source, destination = map(Path, sys.argv[1:3])
roles = sorted(set(sys.argv[3:])) or sorted(p.stem for p in source.glob("*.toml"))
if not roles:
    sys.exit("No custom-agent definitions found.")
if any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", role) for role in roles):
    print("Expected role names without .toml after --check.", file=sys.stderr)
    sys.exit(2)


def check(role):
    definition = source / (role + ".toml")
    link = destination / definition.name
    try:
        if not definition.is_file():
            return "missing definition"
        with definition.open("rb") as stream:
            config = tomllib.load(stream)
        if config.get("name") != role:
            return "role name mismatch"
        for field in ("description", "developer_instructions"):
            if not isinstance(config.get(field), str) or not config[field].strip():
                return f"missing {field}"
        if not link.is_symlink():
            return "operator-managed path" if link.exists() else "missing link"
        if not link.exists():
            return "broken link"
        if not link.samefile(definition):
            return "different source"
    except (tomllib.TOMLDecodeError, UnicodeError):
        return "invalid TOML"
    except PermissionError:
        return "permission denied"
    except OSError:
        return "unreadable definition or link"
    return "ok"


failed = 0
for role in roles:
    status = check(role)
    print(f"{role}: {status}")
    failed += status != "ok"
print(f"Definitions and links checked={len(roles)} failed={failed} runtime=unverified")
print("In the case session, probe each authorized role with an acknowledgement only, without tools or evidence.")
sys.exit(int(bool(failed)))
PY
fi

if [[ "${DRY_RUN}" == false ]]; then
  mkdir -p -- "${DEST_DIR}"
fi

# Remove only retired links owned by this source checkout. Preserve real files
# and links to other checkouts, including operator-managed replacements.
for name in case-manager.toml scribe-agent.toml; do
  destination="${DEST_DIR}/${name}"
  source="${SOURCE_DIR}/${name}"
  if [[ ! -e "${source}" && -L "${destination}" && "$(readlink "${destination}")" == "${source}" ]]; then
    if [[ "${DRY_RUN}" == true ]]; then
      printf 'Would unlink retired entry: %s\n' "${destination}"
    else
      rm -- "${destination}"
      printf 'Unlinked retired entry: %s\n' "${destination}"
    fi
  fi
done

linked=0
unchanged=0
conflicts=0
found=0

for source in "${SOURCE_DIR}"/*.toml; do
  [[ -f "${source}" ]] || continue
  found=$((found + 1))
  name="$(basename -- "${source}")"
  destination="${DEST_DIR}/${name}"

  if [[ -L "${destination}" ]]; then
    current_target="$(readlink "${destination}")"
    if [[ "${current_target}" == "${source}" ]]; then
      printf 'Unchanged: %s -> %s\n' "${destination}" "${source}"
      unchanged=$((unchanged + 1))
      continue
    fi
  elif [[ -e "${destination}" ]]; then
    printf 'Conflict: refusing to replace existing path: %s\n' "${destination}" >&2
    conflicts=$((conflicts + 1))
    continue
  fi

  if [[ "${DRY_RUN}" == true ]]; then
    printf 'Would link: %s -> %s\n' "${destination}" "${source}"
  else
    ln -sfn -- "${source}" "${destination}"
    printf 'Linked: %s -> %s\n' "${destination}" "${source}"
  fi
  linked=$((linked + 1))
done

if (( found == 0 )); then
  printf 'No standalone custom-agent TOML files found: %s\n' "${SOURCE_DIR}" >&2
  exit 1
fi

printf 'Summary: linked=%d unchanged=%d conflicts=%d%s\n' \
  "${linked}" "${unchanged}" "${conflicts}" \
  "$([[ "${DRY_RUN}" == true ]] && printf ' (dry run)')"

if (( conflicts > 0 )); then
  exit 1
fi
