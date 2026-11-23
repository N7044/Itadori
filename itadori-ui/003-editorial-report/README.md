## Variant: Editorial Report (light, document-style)

### Design stance
The scan as a broadsheet: quiet paper background, serif headlines, findings
written like report entries with dek paragraphs, and a pull-quote attack
chain. The contrast pole to the two dark variants — proof that "security
tool" doesn't have to mean "black screen, green text".

### Key choices
- Layout: single centered column, double-rule masthead, summary box set
  aside like a print sidebar, findings as clickable report entries with a
  vertical verdict margin
- Typography: Newsreader serif for headlines and deks, Inter for UI,
  JetBrains Mono strictly for machine artifacts (ids, predicates, evidence)
- Color: warm paper (#faf8f4), ink black, muted brick-red/forest/ochre
  verdict colors — print-like, restrained
- Interaction: verdict tabs styled as serif text links, entries expand
  in place to reveal predicate + terminal-dark evidence block (the one
  deliberate inversion — evidence still looks like a terminal), toast on
  actions

### Trade-offs
- Strong at: readability, stakeholder trust, long-form review; findings read
  like journalism, not log lines
- Weak at: scanning 171 items quickly; no dense data affordances (no table,
  no multi-column)

### Best for
- Report readers: engineering managers, clients, auditors — anyone who needs
  to understand WHAT was proven without living in a dashboard
