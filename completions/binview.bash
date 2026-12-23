# bash completion for binview
#
# The option list is kept in step with the comparisons in runCli() in
# src/main.cpp. Note that -h/--help and -f are accepted there but are not in
# the usage text, so they would be easy to miss when editing this.

_binview() {
    local cur prev opts
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD - 1]}"

    opts='--json --sections --symbols --strings --all --filter --hex --min
          --no-pager --stdout --pager --no-color --version --help --gui'

    case "$prev" in
        --min)
            # The parser accepts 3 to 32; these are the lengths worth typing.
            COMPREPLY=($(compgen -W '3 4 6 8 10 12 16 20 24 32' -- "$cur"))
            return 0
            ;;
        --filter | -f | --hex)
            # Free text and addresses; nothing sensible to offer.
            return 0
            ;;
    esac

    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "$opts" -- "$cur"))
        return 0
    fi

    compopt -o filenames 2>/dev/null
    COMPREPLY=($(compgen -f -- "$cur"))
}

complete -F _binview binview
