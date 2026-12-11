# Source this file from bash or zsh (". ./setenv.sh") after building go/bin/mtc.
# It adds go/bin to PATH and loads shell completion for mtc.

if [ -n "$ZSH_VERSION" ]; then
	case "$ZSH_EVAL_CONTEXT" in *:file*) ;; *) echo "setenv.sh: source this file, do not run it" >&2; exit 1 ;; esac
	_mtc_shell=zsh
elif [ -n "$BASH_VERSION" ]; then
	if [ "${BASH_SOURCE[0]}" = "$0" ]; then echo "setenv.sh: source this file, do not run it" >&2; exit 1; fi
	_mtc_shell=bash
else
	echo "setenv.sh: only bash and zsh are supported" >&2
	return 1
fi

_mtc_bin="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)/go/bin"

if [ ! -x "$_mtc_bin/mtc" ]; then
	echo "setenv.sh: $_mtc_bin/mtc not found, run 'go build -o bin/mtc ./cmd/mtc' in go/ first" >&2
	unset _mtc_shell _mtc_bin
	return 1
fi

case ":$PATH:" in
*":$_mtc_bin:"*) ;;
*) export PATH="$_mtc_bin:$PATH" ;;
esac

# The zsh completion script needs compinit to have run, as it does with most zsh setups.
"$_mtc_bin/mtc" completion "$_mtc_shell" >"$_mtc_bin/mtc-completion.$_mtc_shell" &&
	. "$_mtc_bin/mtc-completion.$_mtc_shell"

unset _mtc_shell _mtc_bin
