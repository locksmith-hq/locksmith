# @locksmith-hq/ui

## 1.1.0

### Minor Changes

- 3118f48: AgentLogo draws the mark of Antigravity.
- 37fba66: Badge has `busy`: a ring turns in place of the tag's hole while something goes on.
- - fix(agent-audit): show Antigravity as idle when nobody asked it, and prompts without their tags (#1718)
  - feat(desktop): resizable table columns, and a status column for temporary secrets (#1686)
  - fix(desktop): recordings tell the agent's own secrets and actions apart (#1620)
  - feat(desktop): recordings are read from this computer first and move cleanly (#1616)
  - feat(console): icons and a clearer line for each action of a session (#1604)
  - fix: tell agents of a deleted workspace to stop, and refuse hidden characters in names (#1563)
  - fix(design-system): make the sidebar's action buttons 24px targets (#1435)
  - fix(design-system): keep recovery codes on one line and count users in the role comparison (#1397)
  - feat(console): use the new design system components on their pages (#1388)
- 4804ff8: Table has `resizable`: the user changes how wide the columns are by their edges, and the widths are kept.
- d99b256: Timeline with `newestFirst` slides in an entry that is added on top, and pushes the others down. `useArrivals` does the same for another list.
- c013f86: Timeline takes `newestFirst`: the rail ends in an arrow up, "Newest first", above the entries of a log.

### Patch Changes

- babefa8: ConfirmDialog wraps a long phrase to type, such as an email, inside its sentence. KeyNameField takes a `placeholder`.
- f1308aa: RecoveryCodes keeps each code on one line: two columns when they fit, else one. RoleCompare counts users, not people.
- 30dac48: SidebarMenuAction and SidebarGroupAction are 24px targets (they were 20px), centred where they were.

## 1.0.0

### Major Changes

- - feat(design-system): 19 console components (#1380)
  - feat(console): mark required fields with a star (#1376)
  - feat(console): icons and logos beside the titles of windows about one item (#1321)
  - feat(dialog): icon beside the title of dialogs, side panels and confirmations (#1307)
  - feat(api)!: call service agents agent identities, in the data and the code (#1282)
  - fix(ui): the off switch keeps its 4px gap after minifying (#1184)
  - feat(console): Sentry error tracking with masked replay and end-to-end trace headers (#1160)
  - feat(mcp): requests and approvals for Smith MCP (#1159)
  - feat(ui): clamp long tool descriptions and show MCP servers as Connected (#1154)
  - fix(ui): hover keeps invalid and focus borders, light well, Play restarts RelayPath
  - fix(ui): one name for reveal toggles, step heading level, slide track shadow token
  - feat(ui): open dialog and sheet in a frame on their docs pages; labels dim once
  - feat(ui): state previews on every kit page, and state and contrast fixes across the kit
  - feat(console): find users to invite by name or email as you type
  - feat(console): invite many users at once, with one role for all or one each (#1110)
  - feat(console): Locksmith Setup chapters, tours and colours, docs chips in forms, connection statuses (#1101)
  - fix(ui): switch thumb keeps a 4px gap from the track's edge
  - feat(console): Add connection panel with every sync target, and UI fixes from a live walk (#1094)
  - fix(console): trial 7 and UX review fixes (#1090)
  - feat(console): folded sidebar shows tooltips and each product's pages (#1086)
  - fix(ui): compact empty states show an icon, not the loader's dial (#1068)
  - fix(design-system): picture tile shows an image mark before a name is typed (#1062)

### Minor Changes

- e5038c8: AgentLogo `type` and SessionCard `agentType` take `"agent_identity"` instead of `"service"` (agents with their own credential are now called agent identities).
- 1a7695b: `ComboboxContent` takes `container`, so its list can open inside a modal dialog, which takes pointer events from anything outside it.
- ba7a550: 19 components for the console. Agents and secrets: AccessRequest, ToolPolicy, LiveStrip, FlowMap, SyncTargets, EnvironmentSwitcher, ConnectionTest, RoleCompare, RecoveryCodes. Forms: KeyNameField, ReferenceField, KeyValueEditor, InlineEdit, SaveBar. Data: PagerBar, EventGroup, LiveTail, TimeStamp, UsageStrip.
- 127a1e8: Dialog: `size="wide"` on DialogContent makes a 640px dialog for a list or a table (Invite users), next to the default 440px.
- 0956028: EmptyState: a compact empty state shows an icon in place of the small vault dial, which read as the loader. Pass `icon` for what the slot holds, or it shows one for its kind.
- ecc1951: PageTabs: tabs that are links to pages, drawn like the line Tabs, with the open one marked as the current page. FilterBar: `collapsed` puts the filters behind one Filter button and shows each pick as a removable chip. A `--scope-text` token gives the scope chip's text enough contrast in both themes.

### Patch Changes

- 51cd3d9: PictureAvatar and AvatarUpload: with no name yet, show an image mark instead of "?" or made-up initials.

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
