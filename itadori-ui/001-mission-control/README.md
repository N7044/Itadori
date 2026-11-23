## Variant: Mission Control (dense dev-tool)

### Design stance
A tool-first command deck: everything an operator needs in one dense,
keyboard-flavored screen. Inspired by 21st.dev's dark component polish and
tasteskill.dev's anti-slop dev-tool clarity.

### Key choices
- Layout: fixed sidebar nav + sticky topbar + 6-stat strip + split pane
  (findings list | evidence detail)
- Typography: Inter for prose, JetBrains Mono for every machine artifact
  (ids, paths, predicates, evidence) — evidence reads like a terminal
- Color: near-black blue-gray; verdict colors carry ALL meaning
  (confirmed=red, rejected=green, inconclusive=amber, error=violet)
- Interaction: status filter chips, click-to-inspect detail drawer,
  animated stat counters, toast feedback on actions, kill-chain strip with
  hard-stopped out-of-scope phases struck through

### Trade-offs
- Strong at: triage speed, evidence density, "this is a serious instrument" feel
- Weak at: approachability for non-technical stakeholders; no storytelling

### Best for
- The daily operator persona: security engineers triaging scan output,
  re-verifying fixes, exporting issues
