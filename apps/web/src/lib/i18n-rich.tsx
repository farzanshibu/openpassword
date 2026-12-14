import { Fragment, type ReactNode } from "react";

type Tags = Record<string, (children: ReactNode) => ReactNode>;

/**
 * A translated sentence with markup in it: `rich(t("Read the <a>guide</a>"), { a: (c) => <a href="…">{c}</a> })`.
 * The translator moves the tags and {placeholders} around; values are filled in after the tags are read, so text
 * a person typed can never turn into markup.
 */
export function rich(text: string, tags: Tags, vars: Record<string, ReactNode> = {}): ReactNode {
  const fill = (s: string): ReactNode[] =>
    s.split(/(\{\w+\})/).map((part, i) => {
      const name = /^\{(\w+)\}$/.exec(part)?.[1];
      return <Fragment key={i}>{name && Object.hasOwn(vars, name) ? vars[name] : part}</Fragment>;
    });
  // split with two capture groups: [text, tag, inner, text, tag, inner, …, text]
  const pieces = text.split(/<(\w+)>([\s\S]*?)<\/\1>/);
  const out: ReactNode[] = [];
  for (let i = 0; i < pieces.length; i += 3) {
    out.push(<Fragment key={i}>{fill(pieces[i])}</Fragment>);
    if (i + 1 < pieces.length) out.push(<Fragment key={i + 1}>{Object.hasOwn(tags, pieces[i + 1]) ? tags[pieces[i + 1]](fill(pieces[i + 2])) : fill(pieces[i + 2])}</Fragment>);
  }
  return out;
}
