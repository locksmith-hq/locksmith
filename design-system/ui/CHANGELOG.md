# @locksmith-hq/ui

## 0.3.0

### Minor Changes

- 47c1465: Alert: a `warning` variant (amber), for something that needs attention but is not broken.
- - fix(console): UI review of trial 4
  - fix(design-system): loader dial stays still under reduced motion
  - fix(design-system): keep the loader and hover motion as they were; the loop is only for big animated marks
  - feat(design-system): one logo animation everywhere (#1026)
  - fix(timeline): keep reveal in order past ten entries and off under reduced motion
  - feat(timeline): key-tag rail, TimelineSubject and plan states
  - feat(input-otp): one box per digit for the email sign-in code
  - feat(console): page tabs sit under the page title
  - fix(ui): sidebar menu items stay on one line (#952)
  - fix(ui): user avatars are always fixed-size circles (#953)
  - feat(web): dashboard banners, users, heatmap, line chart, blocked key uses and redaction failures
  - feat(ui): MCP logo and globe icons on kind tags
  - feat: read-only email, login provider, user and project pictures, new project dialog
- 1138b14: Secret: `defaultRevealed`, to start with the value shown on a page whose own step already revealed it.
- 16eebaa: Timeline: a redesigned rail of key-tag nodes, tinted by tone and agent, with icons, key tags and an opt-in reveal. New `TimelineItem` for composing entries, `state` (done, current, upcoming) for a plan's progress, and `TimelineSubject` to hang the rail from the session, project or secret the entries belong to. `items` keeps working as before.

### Patch Changes

- d94e53c: Sidebar: menu buttons and sub-buttons never wrap their text onto a second line; a long label stays on one line and is cut with an ellipsis.

## 0.2.0

### Minor Changes

- - fix(ui): side panels never scroll sideways or overlap the close button
  - feat(console): say "user" instead of "person", and rebuild Give access as a search across users and agents
  - fix(ui): Alert action takes its own column so text never runs under it
  - feat(web): Grants and gateway Settings pages on real data
  - feat(ui): move generic console parts into the design system
  - feat(console): cleaner secret row, spinner on save and delete, faster sealed writes
  - fix(ui): style ConfirmDialog like the alert dialog it wraps
  - fix(design-system): the mark moves one part at a time and its ring only turns clockwise
  - feat(design-system): one @locksmith-hq/ui package where className wins; console and desktop on the kit; paid code leaves the repo
