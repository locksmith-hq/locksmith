// SPDX-License-Identifier: GPL-2.0
// Programs that start and end, and which of them belong to an agent. A part of agent-audit.bpf.c.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child) {
  __u32 p = BPF_CORE_READ(parent, tgid), c = BPF_CORE_READ(child, tgid), *r, v;
  if (p == c || !(r = bpf_map_lookup_elem(&tracked, &p)))
    return 0;
  v = *r;
  track(c, v);
  return plain(K_FORK, c, 0);
}

// The last part of a path in user memory, in `s->n`. Returns the length of the whole text with its zero.
// The search has no branches: the kernel checks a program by following every way through it, and a branch per letter
// is more ways than it accepts.
static __always_inline long last_name(struct scratch *s, unsigned long at) {
  __u64 from = 0;
  long n = bpf_probe_read_user_str(s->s, sizeof(s->s), (void *)at);
  if (n <= 0)
    return 0;
  for (__u64 i = 0; i < sizeof(s->s); i++) {
    __u64 other = (unsigned char)s->s[i] ^ '/', hit;
    barrier_var(other);
    hit = ((other - 1) & (i - (__u64)n)) >> 63; // 1 for a slash inside the text.
    barrier_var(hit);
    from = from * (1 - hit) + (i + 1) * hit;
  }
  __builtin_memset(&s->n, 0, sizeof(s->n));
  if (n - (long)from > 0 && n - (long)from <= NAME)
    bpf_probe_read_kernel_str(s->n.s, NAME, &s->s[from & (sizeof(s->s) - 1)]);
  return n;
}

static __always_inline int begin(struct scratch *s) {
  __u32 p = me();
  struct event *e;
  track(p, p);
  if (!(e = slot(sizeof(*e))))
    return 1;
  fill(&e->h, K_BEGIN, p);
  __builtin_memcpy(e->data, s->n.s, NAME);
  e->h.len = NAME;
  bpf_ringbuf_submit(e, 0);
  return 1;
}

// Whether the program that just started is an agent: by its own name, or by the script an interpreter runs.
static __always_inline int is_agent(struct linux_binprm *b, unsigned long at, unsigned long end) {
  __u32 k = 0, *v;
  bool interpreter = false;
  struct scratch *s = bpf_map_lookup_elem(&scratch, &k);
  if (!s)
    return 0;
  __builtin_memset(&s->n, 0, sizeof(s->n));
  bpf_probe_read_kernel_str(s->n.s, NAME, BPF_CORE_READ(b, file, f_path.dentry, d_name.name));
  v = bpf_map_lookup_elem(&names, &s->n);
  if (v && *v == 1)
    return begin(s);
  interpreter = v && *v == 2;
  for (int i = 0; i < 4 && at < end; i++) {
    long n = last_name(s, at);
    if (n <= 0)
      return 0;
    at += n;
    if (i && s->s[0] == '-')
      continue;
    v = bpf_map_lookup_elem(&names, &s->n);
    if (v && *v == 1 && (i == 0 || interpreter))
      return begin(s);
    if (i == 0)
      interpreter |= v && *v == 2;
    else
      return 0; // The script, and it is not an agent.
  }
  return 0;
}

// A program outside the agent's tree runs a file the agent wrote (a scheduled job, a file watcher's build): what it does
// is the agent's doing, so follow it. `agents::runs` is the same rule for the other platforms.
static __always_inline int picked_up(struct dentry *d, struct writer *w) {
  __u32 r = w->root, by = w->pid;
  if (setting(0) == me())
    return 0;
  track(me(), r);
  return path_of(K_PICKED, d, by, FOLLOWED, r);
}

// Whether this process is an interpreter that was started to run this file: its arguments name it as the script. What
// only reads the file (an editor, the prompt's git, a backup) is not followed, and nothing is said of it.
static __always_inline bool runs(struct dentry *d) {
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  unsigned long at = BPF_CORE_READ(t, mm, arg_start), end = BPF_CORE_READ(t, mm, arg_end);
  struct name file = {};
  bool option = false, interpreter;
  __u32 k = 0, *v;
  struct scratch *s = bpf_map_lookup_elem(&scratch, &k);
  if (!s)
    return false;
  __builtin_memset(&s->n, 0, sizeof(s->n));
  bpf_probe_read_kernel_str(s->n.s, NAME, BPF_CORE_READ(t, mm, exe_file, f_path.dentry, d_name.name));
  v = bpf_map_lookup_elem(&names, &s->n);
  interpreter = v && *v == 2;
  // Too long to compare: an interpreter that opens it is near enough.
  if (bpf_probe_read_kernel_str(file.s, NAME, BPF_CORE_READ(d, d_name.name)) >= NAME)
    return interpreter;
  for (int i = 0; i < 5 && at < end; i++) {
    __u64 *a = (__u64 *)file.s, *b = (__u64 *)s->n.s;
    long n = last_name(s, at);
    if (n <= 0)
      return false;
    at += n;
    if (!i) {
      // `busybox` has the name of the shell it is only here.
      v = bpf_map_lookup_elem(&names, &s->n);
      if (!interpreter && !(v && *v == 2))
        return false;
      continue;
    }
    if (s->s[0] == '-') {
      option = true;
      continue;
    }
    if (!((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3])))
      return true;
    if (!option)
      return false;
    option = false;
  }
  return false;
}

// The variables that say for which tool call an agent started a program begin with these eight letters.
#define EIGHT(a, b, c, d, e, f, g, h)                                                                                  \
  ((__u64)a | (__u64)b << 8 | (__u64)c << 16 | (__u64)d << 24 | (__u64)e << 32 | (__u64)f << 40 | (__u64)g << 48 |    \
   (__u64)h << 56)
struct walk {
  unsigned long at, end;
  __u32 root;
  bool inside;
};
static long variable(__u32 i, struct walk *w) {
  __u32 k = 0;
  struct scratch *s = bpf_map_lookup_elem(&scratch, &k);
  long n;
  if (!s || w->at >= w->end)
    return 1;
  n = bpf_probe_read_user_str(s->s, sizeof(s->s), (void *)w->at);
  if (n <= 0)
    return 1;
  // One that is longer than the room is read in parts, and only its beginning has the name.
  if (!w->inside && n > 8 && n <= 256) {
    __u64 name = *(__u64 *)s->s;
    if (name == EIGHT('C', 'O', 'D', 'E', 'X', '_', 'T', 'O') || name == EIGHT('L', 'O', 'C', 'K', 'S', 'M', 'I', 'T')) {
      struct {
        struct header h;
        char data[256];
      } *e = slot(sizeof(*e));
      if (!e)
        return 1;
      fill(&e->h, K_ID, w->root);
      e->h.len = n;
      bpf_probe_read_kernel(e->data, sizeof(e->data), s->s);
      bpf_ringbuf_submit(e, 0);
    }
  }
  w->inside = n == sizeof(s->s);
  w->at += w->inside ? n - 1 : n;
  return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *t, int old, struct linux_binprm *b) {
  unsigned long s = BPF_CORE_READ(t, mm, arg_start), end = BPF_CORE_READ(t, mm, arg_end);
  __u32 r = root();
  if (!r) {
    struct dentry *d = BPF_CORE_READ(b, file, f_path.dentry);
    struct file_key key = {.ino = BPF_CORE_READ(d, d_inode, i_ino), .dev = BPF_CORE_READ(d, d_sb, s_dev)};
    struct writer *w = bpf_map_lookup_elem(&wrote, &key);
    if (w)
      picked_up(d, w);
    r = root();
  }
  if (!r) {
    if (!setting(1) || !is_agent(b, s, end))
      return 0;
    r = me();
  }
  path_of(K_EXEC, BPF_CORE_READ(b, file, f_path.dentry), 0, 0, r);
  for (int k = 0; k < 40 && s < end; k++) {
    __u64 l = end - s;
    struct piece *e = slot(sizeof(*e));
    if (!e)
      return 0;
    fill(&e->h, K_ARGS, r);
    if (l > PIECE)
      l = PIECE;
    e->h.a = k;
    e->h.len = l;
    if (bpf_probe_read_user(e->data, ((l - 1) & (PIECE - 1)) + 1, (void *)s))
      e->h.len = 0;
    bpf_ringbuf_submit(e, 0);
    s += l;
  }
  struct walk w = {.at = BPF_CORE_READ(t, mm, env_start), .end = BPF_CORE_READ(t, mm, env_end), .root = r};
  bpf_loop(4096, variable, &w, 0);
  return 0;
}

static __always_inline struct file *file_of(__u32 fd) {
  struct fdtable *t = BPF_CORE_READ((struct task_struct *)bpf_get_current_task(), files, fdt);
  struct file *f = 0;
  if (fd < BPF_CORE_READ(t, max_fds))
    bpf_probe_read_kernel(&f, sizeof(f), BPF_CORE_READ(t, fd) + fd);
  return f;
}

static __always_inline int closed(struct file *f) {
  struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
  __u32 m = BPF_CORE_READ(f, f_mode);
  if (!(m & FMODE_WRITE) || (BPF_CORE_READ(d, d_inode, i_mode) & S_IFMT) != S_IFREG)
    return 0;
  return path(K_CLOSED, d, m);
}

static long close_one(__u32 fd, void *unused) {
  struct file *f = file_of(fd);
  if (f)
    closed(f);
  return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit_, struct task_struct *t) {
  __u32 p = me();
  int c;
  if (!root() || BPF_CORE_READ(t, signal, live.counter) > 0)
    return 0;
  // Its files are closed without a system call.
  if (setting(2))
    bpf_loop(1024, close_one, &p, 0);
  c = BPF_CORE_READ(t, signal, group_exit_code);
  plain(K_EXIT, c ? c : BPF_CORE_READ(t, exit_code), 0);
  bpf_map_delete_elem(&tracked, &p);
  return 0;
}

SEC("fentry/security_task_kill")
int BPF_PROG(on_signal, struct task_struct *t, void *info, int sig) {
  return sig ? plain(K_SIGNAL, BPF_CORE_READ(t, tgid), sig) : 0;
}
