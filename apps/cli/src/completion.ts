/** Shell completion scripts generated from the command tree: bash, zsh and fish. */
import { CATEGORIES } from "@openpassword/core";
import { walk, type CommandSpec, type FlagSpec } from "./args.ts";
import { categorySlug } from "./categories.ts";

interface Node {
  path: string;
  subs: string[];
  flags: string[];
  /** flags that take a value, with their fixed choices if any */
  valued: { flag: string; choices: string[] }[];
  specs: FlagSpec[];
  summary: string;
  subSummaries: [string, string][];
}

const CATEGORY_WORDS = CATEGORIES.map((c) => categorySlug(c.id));

function nodes(root: CommandSpec, globals: FlagSpec[]): Node[] {
  const out: Node[] = [];
  walk(root, (path) => {
    const cmd = path[path.length - 1];
    const specs = [...(cmd.flags ?? []), ...globals].filter((f) => !f.hidden);
    const subs = (cmd.commands ?? []).filter((c) => !c.hidden);
    out.push({
      path: path.slice(1).map((c) => c.name).join(" "),
      subs: subs.flatMap((c) => [c.name]),
      flags: [...specs.map((f) => `--${f.name}`), "--help"],
      valued: specs
        .filter((f) => f.type !== "boolean" && !f.optionalValue)
        .map((f) => ({ flag: `--${f.name}`, choices: f.choices ?? (/^categor/.test(f.name) ? CATEGORY_WORDS : []) })),
      specs,
      summary: cmd.summary,
      subSummaries: subs.map((c) => [c.name, c.summary]),
    });
  });
  return out;
}

const q = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;

export function bashCompletion(root: CommandSpec, globals: FlagSpec[]): string {
  const ns = nodes(root, globals);
  const words = ns.map((n) => `    ${q(n.path)}) echo ${q([...n.subs, ...n.flags].join(" "))} ;;`).join("\n");
  const paths = ns.filter((n) => n.path).map((n) => q(n.path)).join("|");
  const values = [...new Map(ns.flatMap((n) => n.valued).map((v) => [v.flag, v])).values()]
    .map((v) => `    ${v.flag}) ${v.choices.length ? `COMPREPLY=( $(compgen -W ${q(v.choices.join(" "))} -- "$cur") )` : `COMPREPLY=( $(compgen -f -- "$cur") )`}; return ;;`)
    .join("\n");
  return `# bash completion for opw (OpenPassword CLI)
# Load it with:  source <(opw completion bash)   or save it to /etc/bash_completion.d/opw
__opw_words() {
  case "$1" in
${words}
  esac
}
__opw_is_cmd() {
  case "$1" in
    ${paths || "''"}) return 0 ;;
  esac
  return 1
}
_opw() {
  local cur prev cmdpath w next i
  cur="\${COMP_WORDS[COMP_CWORD]}"
  prev="\${COMP_WORDS[COMP_CWORD-1]}"
  case "$prev" in
${values}
  esac
  cmdpath=""
  for ((i=1; i<COMP_CWORD; i++)); do
    w="\${COMP_WORDS[i]}"
    [ "$w" = "--" ] && return 0
    case "$w" in -*) continue ;; esac
    if [ -z "$cmdpath" ]; then next="$w"; else next="$cmdpath $w"; fi
    if __opw_is_cmd "$next"; then cmdpath="$next"; fi
  done
  COMPREPLY=( $(compgen -W "$(__opw_words "$cmdpath")" -- "$cur") )
  if [ \${#COMPREPLY[@]} -eq 0 ]; then COMPREPLY=( $(compgen -f -- "$cur") ); fi
}
complete -o default -F _opw opw
`;
}

export function zshCompletion(root: CommandSpec, globals: FlagSpec[]): string {
  const ns = nodes(root, globals);
  const words = ns.map((n) => `    ${q(n.path)}) reply=(${[...n.subs, ...n.flags].map(q).join(" ")}) ;;`).join("\n");
  const paths = ns.filter((n) => n.path).map((n) => q(n.path)).join("|");
  const values = [...new Map(ns.flatMap((n) => n.valued).map((v) => [v.flag, v])).values()]
    .map((v) => `    ${v.flag}) ${v.choices.length ? `compadd -- ${v.choices.map(q).join(" ")}` : "_files"}; return ;;`)
    .join("\n");
  return `#compdef opw
# zsh completion for opw (OpenPassword CLI)
# Load it with:  source <(opw completion zsh)   or save it as _opw in a directory on $fpath
__opw_words() {
  case "$1" in
${words}
    *) reply=() ;;
  esac
}
__opw_is_cmd() {
  case "$1" in
    ${paths || "''"}) return 0 ;;
  esac
  return 1
}
_opw() {
  local cmdpath="" w next i
  local -a reply
  case "\${words[CURRENT-1]}" in
${values}
  esac
  for ((i=2; i<CURRENT; i++)); do
    w="\${words[i]}"
    [[ "$w" == "--" ]] && { _normal; return; }
    [[ "$w" == -* ]] && continue
    if [[ -z "$cmdpath" ]]; then next="$w"; else next="$cmdpath $w"; fi
    if __opw_is_cmd "$next"; then cmdpath="$next"; fi
  done
  __opw_words "$cmdpath"
  if (( \${#reply} )); then compadd -- "\${reply[@]}"; fi
  _files
}
if [ "$funcstack[1]" = "_opw" ]; then
  _opw "$@"
else
  compdef _opw opw
fi
`;
}

export function fishCompletion(root: CommandSpec, globals: FlagSpec[]): string {
  const ns = nodes(root, globals);
  const lines: string[] = [
    "# fish completion for opw (OpenPassword CLI)",
    "# Load it with:  opw completion fish | source   or save it to ~/.config/fish/completions/opw.fish",
    `set -g __opw_paths ${ns.filter((n) => n.path).map((n) => q(n.path)).join(" ")}`,
    "function __opw_cmdpath",
    "    set -l p ''",
    "    for w in (commandline -opc)[2..-1]",
    "        string match -q -- '-*' $w; and continue",
    "        if test -z \"$p\"; set next $w; else; set next \"$p $w\"; end",
    "        contains -- $next $__opw_paths; and set p $next",
    "    end",
    "    echo $p",
    "end",
    "function __opw_is",
    "    set -l p (__opw_cmdpath)",
    '    test "$p" = "$argv[1]"',
    "end",
  ];
  for (const n of ns) {
    const cond = `"__opw_is '${n.path}'"`;
    for (const [name, summary] of n.subSummaries) lines.push(`complete -c opw -n ${cond} -f -a ${q(name)} -d ${q(summary)}`);
    for (const f of n.specs) {
      const choices = f.choices ?? (/^categor/.test(f.name) ? CATEGORY_WORDS : null);
      const parts = [`complete -c opw -n ${cond} -l ${f.name}`];
      if (f.short) parts.push(`-s ${f.short}`);
      if (f.type !== "boolean" && !f.optionalValue) parts.push(choices ? `-x -a ${q(choices.join(" "))}` : "-r");
      parts.push(`-d ${q(f.description)}`);
      lines.push(parts.join(" "));
    }
  }
  return lines.join("\n") + "\n";
}
