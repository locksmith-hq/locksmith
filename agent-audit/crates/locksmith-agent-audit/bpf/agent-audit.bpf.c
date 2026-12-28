// SPDX-License-Identifier: GPL-2.0
// The kernel side of the recorder on Linux. It watches at the points where the kernel does the work, so it does not
// matter which system call, or io_uring, asked for it. It only reports the processes of an agent; the rest of the
// computer never leaves the kernel. It observes and never blocks.
//
// The kernel requires this file's licence to be GPL-compatible. It talks to the rest of the recorder only through maps.
// clang-format off: the order matters
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
// The numbers of the system calls. Not through <asm/unistd.h>: a build for ARM on another computer finds the wrong ones.
#if defined(__TARGET_ARCH_x86)
#include <asm/unistd_64.h>
#else
#define __ARCH_WANT_RENAMEAT
#include <asm-generic/unistd.h>
#endif
// clang-format on

char LICENSE[] SEC("license") = "GPL";

// The kernel's own types, only the fields used here. Their places are filled in for the running kernel at load time.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct mm_struct {
  unsigned long arg_start, arg_end, env_start, env_end;
  struct file *exe_file;
};
typedef struct {
  int counter;
} atomic_t;
struct signal_struct {
  atomic_t live;
  int group_exit_code;
};
struct thread_info {
  __u32 status;
};
struct task_struct {
  struct thread_info thread_info;
  struct task_struct *real_parent;
  int tgid;
  struct mm_struct *mm;
  struct files_struct *files;
  struct fs_struct *fs;
  struct signal_struct *signal;
  int exit_code;
  __u64 start_time;
};
struct inode {
  unsigned short i_mode;
  unsigned long i_ino;
  long long i_size;
};
struct super_block {
  __u32 s_dev;
};
struct qstr {
  const unsigned char *name;
};
struct dentry {
  struct dentry *d_parent;
  struct qstr d_name;
  struct inode *d_inode;
  struct super_block *d_sb;
};
struct path {
  struct dentry *dentry;
};
typedef struct {
  long long counter;
} atomic64_t;
typedef struct {
  atomic64_t refcnt;
} file_ref_t;
struct file {
  struct path f_path;
  unsigned int f_mode;
  void *private_data;
  file_ref_t f_ref;
};
// Before kernel 6.13.
struct file___counted {
  atomic64_t f_count;
};
struct fdtable {
  unsigned int max_fds;
  struct file **fd;
};
struct files_struct {
  struct fdtable *fdt;
};
struct fs_struct {
  struct path pwd;
};
struct kernel_siginfo {
  int si_code;
};
// The registers of a system call.
struct pt_regs___call {
#if defined(__TARGET_ARCH_x86)
  unsigned long di, si, dx, r10, r8, orig_ax;
#else
  __u64 regs[31], orig_x0;
  int syscallno;
#endif
};
struct filename {
  const char *name;
};
struct open_flags {
  int open_flag;
};
struct linux_binprm {
  struct file *file;
};
struct renamedata {
  struct dentry *old_dentry, *new_dentry;
};
struct iattr {
  unsigned int ia_valid;
  unsigned short ia_mode;
};
struct sock_common {
  unsigned short skc_family;
  __u16 skc_num, skc_dport;
  __u32 skc_rcv_saddr, skc_daddr;
  struct {
    unsigned char b[16];
  } skc_v6_daddr;
  struct {
    unsigned char b[16];
  } skc_v6_rcv_saddr;
};
struct sock {
  struct sock_common __sk_common;
};
struct socket {
  short type;
  struct sock *sk;
};
struct iovec {
  void *iov_base;
  __u64 iov_len;
};
struct iov_iter {
  unsigned char iter_type;
  unsigned long iov_offset, count, nr_segs;
  // One place for all kinds: a list of parts, or the program's memory itself. The kernel's other names for it changed.
  const void *kvec;
};
struct msghdr {
  void *msg_name;
  int msg_namelen;
  struct iov_iter msg_iter;
};
enum iter_type { ITER_IOVEC = 100, ITER_UBUF };
#pragma clang attribute pop
struct sockaddr;

// The order is the one of `Kind` in agent-audit-core/src/linux.rs.
enum kind {
  K_FORK = 1,
  K_EXEC,
  K_ARGS,
  K_EXIT,
  K_OPEN_WRITE,
  K_READ,
  K_CLOSED,
  K_UNLINK,
  K_RMDIR,
  K_MKDIR,
  K_LINK,
  K_SYMLINK,
  K_FROM,
  K_TO,
  K_RENAMED,
  K_ATTR,
  K_CONNECT,
  K_SEND,
  K_LISTEN,
  K_BIND,
  K_MKNOD,
  K_PICKED,
  K_BEGIN,
  K_SIGNAL,
  K_DATA,
  K_DIR,
  K_NAME,
  K_BLIND,
  K_REFUSED,
  K_ID,
};

#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IFBLK 0060000
#define FMODE_READ 1
#define FMODE_WRITE 2
#define FMODE_EXEC 0x20
#define CUT 1      // b: the path was longer than fits
#define FOLLOWED 2 // b: the program is followed from here

struct header {
  __u64 t, ino, size;
  __u32 kind, pid, ppid, tid, root, dev, a, b, spare, len;
};
_Static_assert(sizeof(struct header) == 64, "HEADER in agent-audit-core/src/linux.rs");

#define PATH 1024
#define PIECE 4096
struct event {
  struct header h;
  char data[PATH + 256];
};
struct piece {
  struct header h;
  char data[PIECE];
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 26);
} events SEC(".maps");
// Process -> the agent it belongs to.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, __u32);
  __type(value, __u32);
} tracked SEC(".maps");
// Events that did not fit.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} lost SEC(".maps");
// [0] this recorder's process, [1] whether to look for agents as they start, [2] whether it watches system calls.
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 3);
  __type(key, __u32);
  __type(value, __u32);
} settings SEC(".maps");
#define NAME 32
struct name {
  char s[NAME];
};
// Names agents start under, and names of interpreters (value 2).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct name);
  __type(value, __u32);
} names SEC(".maps");
struct file_key {
  __u64 ino;
  __u32 dev, pad;
};
struct writer {
  __u32 pid, root;
  __u64 t;
};
// Files an agent wrote.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 65536);
  __type(key, struct file_key);
  __type(value, struct writer);
} wrote SEC(".maps");
struct scratch {
  char s[1024];
  struct name n;
};
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct scratch);
} scratch SEC(".maps");

static __always_inline __u32 me(void) { return bpf_get_current_pid_tgid() >> 32; }

static __always_inline __u32 root(void) {
  __u32 p = me(), *r = bpf_map_lookup_elem(&tracked, &p);
  return r ? *r : 0;
}

static __always_inline __u32 setting(__u32 k) {
  __u32 *v = bpf_map_lookup_elem(&settings, &k);
  return v ? *v : 0;
}

static __always_inline void missed(void) {
  __u32 k = 0;
  __u64 *n = bpf_map_lookup_elem(&lost, &k);
  if (n)
    __sync_fetch_and_add(n, 1);
}

static __always_inline void *slot(const __u64 size) {
  void *e = bpf_ringbuf_reserve(&events, size, 0);
  if (!e)
    missed();
  return e;
}

// One that finds no room is not followed, which must not go unsaid.
static __always_inline void track(__u32 p, __u32 r) {
  if (bpf_map_update_elem(&tracked, &p, &r, BPF_ANY))
    missed();
}

static __always_inline void fill(struct header *h, __u32 kind, __u32 r) {
  __u64 id = bpf_get_current_pid_tgid();
  struct task_struct *t = (void *)bpf_get_current_task();
  __builtin_memset(h, 0, sizeof(*h));
  h->t = bpf_ktime_get_ns();
  h->kind = kind;
  h->pid = id >> 32;
  h->tid = (__u32)id;
  h->ppid = BPF_CORE_READ(t, real_parent, tgid);
  h->root = r;
}

static __always_inline int plain(__u32 kind, __u32 a, __u32 b) {
  __u32 r = root();
  struct header *h;
  if (!r || !(h = slot(sizeof(*h))))
    return 0;
  fill(h, kind, r);
  h->a = a;
  h->b = b;
  bpf_ringbuf_submit(h, 0);
  return 0;
}

// The path of a file: names from the file up, each ended by a zero. The other side turns it round and adds the mount.
static __always_inline int path_of(__u32 kind, struct dentry *d, __u32 a, __u32 b, __u32 r) {
  struct event *e;
  struct inode *i;
  __u32 off = 0;
  if (!r || !(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, kind, r);
  e->h.a = a;
  e->h.dev = BPF_CORE_READ(d, d_sb, s_dev);
  i = BPF_CORE_READ(d, d_inode);
  if (i) {
    e->h.ino = BPF_CORE_READ(i, i_ino);
    e->h.size = BPF_CORE_READ(i, i_size);
  }
  for (int k = 0; k < 40; k++) {
    struct dentry *up = BPF_CORE_READ(d, d_parent);
    long n;
    if (up == d)
      break;
    if (off >= PATH || k == 39) {
      b |= CUT;
      break;
    }
    n = bpf_probe_read_kernel_str(&e->data[off & (PATH - 1)], 256, BPF_CORE_READ(d, d_name.name));
    if (n <= 0)
      break;
    off += n;
    d = up;
  }
  e->h.b = b;
  e->h.len = off;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

static __always_inline int path(__u32 kind, struct dentry *d, __u32 a) { return path_of(kind, d, a, 0, root()); }

// ---- Programs ----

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

// ---- Files ----

static __always_inline int opened(struct file *f) {
  __u32 m, type, r;
  struct dentry *d;
  struct file_key key = {};
  r = root();
  m = BPF_CORE_READ(f, f_mode);
  d = BPF_CORE_READ(f, f_path.dentry);
  type = BPF_CORE_READ(d, d_inode, i_mode) & S_IFMT;
  key.ino = BPF_CORE_READ(d, d_inode, i_ino);
  key.dev = BPF_CORE_READ(d, d_sb, s_dev);
  if (!r) {
    struct writer *w = type == S_IFREG && (m & FMODE_READ) ? bpf_map_lookup_elem(&wrote, &key) : 0;
    // One that was already running has its script: it was there before the agent.
    if (!w || BPF_CORE_READ((struct task_struct *)bpf_get_current_task(), start_time) <= w->t || !runs(d))
      return 0;
    return picked_up(d, w);
  }
  if (m & FMODE_WRITE) {
    if (type == S_IFREG) {
      struct writer w = {.pid = me(), .root = r, .t = bpf_ktime_get_ns()};
      bpf_map_update_elem(&wrote, &key, &w, BPF_ANY);
    } else if (type != S_IFBLK) {
      return 0;
    }
    return path_of(K_OPEN_WRITE, d, m, 0, r);
  }
  // A program file is opened to be run: the program row says that.
  return (m & FMODE_READ) && type == S_IFREG && !(m & FMODE_EXEC) ? path_of(K_READ, d, m, 0, r) : 0;
}

SEC("fexit/security_file_open")
int BPF_PROG(on_open, struct file *f, int ret) { return ret ? 0 : opened(f); }

SEC("fentry/__fput")
int BPF_PROG(on_close, struct file *f) { return root() ? closed(f) : 0; }

// The kernel moved the result to another place in some versions: ask for it instead of counting arguments.
#define OK()                                                                                                           \
  ({                                                                                                                   \
    __u64 q = 0;                                                                                                       \
    bpf_get_func_ret(ctx, &q);                                                                                         \
    (int)q == 0;                                                                                                       \
  })

SEC("fexit/vfs_unlink")
int BPF_PROG(on_unlink, void *m, struct inode *i, struct dentry *d) { return OK() ? path(K_UNLINK, d, 0) : 0; }
SEC("fexit/vfs_rmdir")
int BPF_PROG(on_rmdir, void *m, struct inode *i, struct dentry *d) { return OK() ? path(K_RMDIR, d, 0) : 0; }
SEC("fexit/vfs_link")
int BPF_PROG(on_link, struct dentry *o, void *m, struct inode *i, struct dentry *d) {
  return OK() ? path(K_LINK, d, 0) : 0;
}
SEC("fexit/vfs_symlink")
int BPF_PROG(on_symlink, void *m, struct inode *i, struct dentry *d) { return OK() ? path(K_SYMLINK, d, 0) : 0; }
SEC("fexit/vfs_mknod")
int BPF_PROG(on_mknod, void *m, struct inode *i, struct dentry *d) { return OK() ? path(K_MKNOD, d, 0) : 0; }

SEC("fexit/vfs_mkdir")
int BPF_PROG(on_mkdir, void *m, struct inode *i, struct dentry *d) {
  // A number (zero is success), or in newer kernels the new folder's address or an error as an address.
  __u64 q = 0;
  __u32 high;
  bpf_get_func_ret(ctx, &q);
  high = q >> 32;
  return (high ? high != 0xffffffff : (__u32)q == 0) ? path(K_MKDIR, d, 0) : 0;
}

SEC("fentry/vfs_rename")
int BPF_PROG(on_rename, struct renamedata *r) {
  path(K_FROM, BPF_CORE_READ(r, old_dentry), 0);
  return path(K_TO, BPF_CORE_READ(r, new_dentry), 0);
}
SEC("fexit/vfs_rename")
int BPF_PROG(on_renamed, struct renamedata *r, int ret) { return plain(K_RENAMED, ret, 0); }

SEC("fexit/notify_change")
int BPF_PROG(on_change, void *m, struct dentry *d, struct iattr *a, void *x, int ret) {
  __u32 v = BPF_CORE_READ(a, ia_valid) & 15;
  return ret || !v ? 0 : path(K_ATTR, d, v | (__u32)BPF_CORE_READ(a, ia_mode) << 8);
}

// ---- Network ----

static __always_inline int net_from(__u32 kind, struct socket *s, void *address, __u32 len, bool user) {
  __u32 r = root();
  struct event *e;
  if (!r || !(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, kind, r);
  e->h.a = BPF_CORE_READ(s, type);
  e->h.len = len > 110 ? 110 : len;
  // A program's own address can end where its memory does, so only as much as it said is read.
  if (user) {
    __u32 n = e->h.len;
    // Without this the compiler drops the mask below, and the kernel can't tell that the length is small.
    barrier_var(n);
    __builtin_memset(e->data, 0, 112);
    bpf_probe_read_user(e->data, n & 127, address);
  } else {
    bpf_probe_read_kernel(e->data, 110, address);
  }
  // The other side reads up to the first zero of a socket's name: there is one even when the name fills the space.
  if (e->h.len < 110)
    e->data[e->h.len & 127] = 0;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

static __always_inline int net(__u32 kind, struct socket *s, void *address, __u32 len) {
  return net_from(kind, s, address, len, false);
}

SEC("fentry/security_socket_bind")
int BPF_PROG(on_bind, struct socket *s, struct sockaddr *a, int n) { return net(K_BIND, s, a, n); }

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_send, struct socket *s, struct msghdr *m, int n) {
  void *a = BPF_CORE_READ(m, msg_name);
  return a ? net(K_SEND, s, a, BPF_CORE_READ(m, msg_namelen)) : 0;
}

static __always_inline int listens(struct socket *s) {
  __u32 r = root();
  struct sock *k = BPF_CORE_READ(s, sk);
  struct event *e;
  __u16 family;
  if (!r || !(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, K_LISTEN, r);
  family = BPF_CORE_READ(k, __sk_common.skc_family);
  __builtin_memset(e->data, 0, 32);
  *(__u16 *)e->data = family;
  *(__u16 *)(e->data + 2) = bpf_htons(BPF_CORE_READ(k, __sk_common.skc_num));
  if (family == 2)
    *(__u32 *)(e->data + 4) = BPF_CORE_READ(k, __sk_common.skc_rcv_saddr);
  else if (family == 10)
    bpf_core_read(e->data + 8, 16, &k->__sk_common.skc_v6_rcv_saddr);
  e->h.a = BPF_CORE_READ(s, type);
  e->h.len = 32;
  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("fentry/security_socket_listen")
int BPF_PROG(on_listen, struct socket *s, int backlog) { return listens(s); }

// ---- What is sent and received ----

#define RECEIVED 1 // a
#define OPENED 2   // a: read inside the program, before it is encrypted
#define OVER 4     // a: the program gave the connection up
#define HALF 8     // a: what names the connection names this direction of it only
#define ADDRESS 28
// Bytes of one connection that are copied, or of one question or answer of an opened one. A question to a model holds all
// that was said before. What comes matters less than what leaves, except the answer to a question that was asked in the
// open: MORE is added for that one.
#define QUESTION (8 * 1024 * 1024)
#define LOOK(a) (((a) & (RECEIVED | OPENED)) == RECEIVED ? 64 * 1024 : QUESTION)
#define MORE (QUESTION - 64 * 1024)
struct data {
  struct header h;
  char address[ADDRESS];
  char data[PIECE - ADDRESS];
};
struct flow {
  __u64 conn;
  __u32 way, pid;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct flow);
  __type(value, __s64); // Below 0 with MORE.
} copied SEC(".maps");
// Where a thread wants what it receives.
struct waiting {
  __u64 conn, at, got;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct waiting);
} receiving SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct waiting);
} opening SEC(".maps");

// One call. Nothing here changes from piece to piece: the kernel would check the function again for each new value.
struct call {
  __u64 conn, k, name, at, n, all;
  __u32 a, root, user;
};

static long copy_piece(__u32 i, void *of) {
  struct call *c = of;
  __u64 from = (__u64)i * (PIECE - ADDRESS), l = c->n > from ? c->n - from : 0;
  struct data *e;
  if (i && !l)
    return 1;
  if (!(e = slot(sizeof(*e))))
    return 1;
  fill(&e->h, K_DATA, c->root);
  e->h.a = c->a;
  e->h.ino = c->conn;
  e->h.size = i ? 0 : c->all;
  __builtin_memset(e->address, 0, ADDRESS);
  if (c->name && c->user) {
    // A name of the older kind is shorter than the space, and its program's memory may end there.
    if (bpf_probe_read_user(e->address, ADDRESS, (void *)c->name))
      bpf_probe_read_user(e->address, 16, (void *)c->name);
  } else if (c->name) {
    bpf_probe_read_kernel(e->address, ADDRESS, (void *)c->name);
  } else if (c->k) {
    struct sock *k = (struct sock *)c->k;
    __u16 family = BPF_CORE_READ(k, __sk_common.skc_family);
    *(__u16 *)e->address = family;
    *(__u16 *)(e->address + 2) = BPF_CORE_READ(k, __sk_common.skc_dport);
    if (family == 2)
      *(__u32 *)(e->address + 4) = BPF_CORE_READ(k, __sk_common.skc_daddr);
    else
      bpf_core_read(e->address + 8, 16, &k->__sk_common.skc_v6_daddr);
  }
  barrier_var(l);
  if (l > sizeof(e->data))
    l = sizeof(e->data);
  if (l && bpf_probe_read_user(e->data, l, (void *)(c->at + from)))
    l = 0;
  e->h.len = ADDRESS + l;
  bpf_ringbuf_submit(e, 0);
  return !l;
}

// Up to 8 MB of one call, in pieces: a question to a model can be sent in one. Of an encrypted one 16 KB: only its
// beginning says something. The first piece says how long the whole was.
// The kernel checks a function that `bpf_loop` calls once, and a loop written out as often as it runs.
__noinline int copy_call(struct call *in) {
  if (!in)
    return 0;
  struct call c = *in;
  __u32 a = c.a;
  __u64 conn = c.conn;
  // The two directions of a connection must know of each other here. With `HALF` those of the whole program do.
  struct flow f = {.conn = a & HALF ? 0 : conn, .way = a, .pid = bpf_get_current_pid_tgid() >> 32};
  __s64 *had, zero = 0, more = -MORE;
  unsigned char begin[5] = {};
  bool sealed;
  if (!(c.root = root()))
    return 0;
  if (!(a & OPENED) && c.n >= sizeof(begin))
    bpf_probe_read_user(begin, sizeof(begin), (void *)c.at);
  sealed = begin[0] >= 0x14 && begin[0] <= 0x17 && begin[1] == 3;
  had = bpf_map_lookup_elem(&copied, &f);
  if (!had) {
    bpf_map_update_elem(&copied, &f, &zero, BPF_ANY);
    if (!(had = bpf_map_lookup_elem(&copied, &f)))
      return 0;
  }
  // An agent talks to its model for hours over one connection: each question and each answer counts anew.
  if (a & OPENED) {
    struct flow other = {.conn = f.conn, .way = a ^ RECEIVED, .pid = f.pid};
    bpf_map_delete_elem(&copied, &other);
  } else if (!(a & RECEIVED) && begin[0] == 'P' && begin[1] == 'O' && begin[2] == 'S' && begin[3] == 'T' && begin[4] == ' ') {
    struct flow answer = {.conn = conn, .way = RECEIVED, .pid = f.pid};
    *had = 0;
    bpf_map_update_elem(&copied, &answer, &more, BPF_ANY);
  }
  if (*had >= LOOK(a))
    c.n = 0;
  *had += c.n;
  bpf_loop(sealed ? 4 : QUESTION / (PIECE - ADDRESS) + 1, copy_piece, &c, 0);
  return 0;
}

static __always_inline int copy(__u32 a, __u64 conn, struct sock *k, void *name, unsigned long at, __u64 n, __u64 all) {
  struct call c = {.conn = conn, .k = (__u64)k, .name = (__u64)name, .at = at, .n = n, .all = all, .a = a};
  return copy_call(&c);
}

// The place of a closed connection is given to the next one, which starts to count anew.
static __always_inline void forget(__u64 conn, __u32 way) {
  struct flow f = {.conn = conn, .way = way, .pid = bpf_get_current_pid_tgid() >> 32};
  bpf_map_delete_elem(&copied, &f);
  f.way |= RECEIVED;
  bpf_map_delete_elem(&copied, &f);
}

SEC("fentry/security_socket_connect")
int BPF_PROG(on_connect, struct socket *s, struct sockaddr *a, int n) {
  if (root())
    forget((__u64)BPF_CORE_READ(s, sk), 0);
  return net(K_CONNECT, s, a, n);
}

static __always_inline bool internet(struct sock *k) {
  __u16 family = BPF_CORE_READ(k, __sk_common.skc_family);
  return family == 2 || family == 10;
}

// One part of what a message is made of: its address in the program, and its length.
static __always_inline __u64 part(struct msghdr *m, __u32 i, unsigned long *at) {
  __u8 type = BPF_CORE_READ(m, msg_iter.iter_type);
  __u64 off = i ? 0 : BPF_CORE_READ(m, msg_iter.iov_offset), n;
  const struct iovec *v = BPF_CORE_READ(m, msg_iter.kvec);
  if (bpf_core_enum_value_exists(enum iter_type, ITER_UBUF) &&
      type == bpf_core_enum_value(enum iter_type, ITER_UBUF)) {
    *at = (unsigned long)v + off;
    return i ? 0 : BPF_CORE_READ(m, msg_iter.count);
  }
  if (type != bpf_core_enum_value(enum iter_type, ITER_IOVEC) || i >= BPF_CORE_READ(m, msg_iter.nr_segs))
    return 0;
  *at = (unsigned long)BPF_CORE_READ(v + i, iov_base) + off;
  n = BPF_CORE_READ(v + i, iov_len);
  return n > off ? n - off : 0;
}

SEC("fentry/security_socket_sendmsg")
int BPF_PROG(on_sent, struct socket *s, struct msghdr *m, int n) {
  struct sock *k = BPF_CORE_READ(s, sk);
  void *name = BPF_CORE_READ(m, msg_name);
  if (!root() || !internet(k))
    return 0;
  for (__u32 i = 0; i < 3; i++) {
    unsigned long at = 0;
    __u64 l = part(m, i, &at);
    if (!l && i)
      break;
    copy(0, (__u64)k, k, name, at, l, i ? 0 : n);
  }
  return 0;
}

SEC("fentry/security_socket_recvmsg")
int BPF_PROG(on_receive, struct socket *s, struct msghdr *m, int n, int flags) {
  struct sock *k = BPF_CORE_READ(s, sk);
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)k};
  unsigned long at = 0;
  // 2 is a look ahead: the same bytes are received again.
  if (!root() || !internet(k) || flags & 2 || !part(m, 0, &at))
    return 0;
  w.at = at;
  bpf_map_update_elem(&receiving, &id, &w, BPF_ANY);
  return 0;
}

SEC("fexit/sock_recvmsg")
int BPF_PROG(on_received, struct socket *s, struct msghdr *m, int flags, int n) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting *w = bpf_map_lookup_elem(&receiving, &id);
  if (!w)
    return 0;
  if (n > 0)
    copy(RECEIVED, w->conn, (struct sock *)w->conn, 0, w->at, n, n);
  bpf_map_delete_elem(&receiving, &id);
  return 0;
}

// Libraries that encrypt take the text from the program: read it there.
SEC("uprobe")
int BPF_KPROBE(tls_write, void *conn, void *at, __u64 n) {
  n &= 0xffffffff;
  return n ? copy(OPENED, (__u64)conn, 0, 0, (unsigned long)at, n, n) : 0;
}
static __always_inline int over(__u64 conn) {
  __u32 r = root();
  struct data *e;
  if (!r)
    return 0;
  forget(conn, OPENED);
  if (!(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, K_DATA, r);
  e->h.a = OPENED | OVER;
  e->h.ino = conn;
  e->h.size = 0;
  __builtin_memset(e->address, 0, ADDRESS);
  e->h.len = ADDRESS;
  bpf_ringbuf_submit(e, 0);
  return 0;
}
SEC("uprobe")
int BPF_KPROBE(tls_over, void *conn) { return over((__u64)conn); }
SEC("uprobe")
int BPF_KPROBE(tls_read, void *conn, void *at, __u64 n, void *got) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)conn, .at = (__u64)at};
  if (root())
    bpf_map_update_elem(&opening, &id, &w, BPF_ANY);
  return 0;
}
SEC("uprobe")
int BPF_KPROBE(tls_read_ex, void *conn, void *at, __u64 n, void *got) {
  __u64 id = bpf_get_current_pid_tgid();
  struct waiting w = {.conn = (__u64)conn, .at = (__u64)at, .got = (__u64)got};
  if (root())
    bpf_map_update_elem(&opening, &id, &w, BPF_ANY);
  return 0;
}
SEC("uretprobe")
int BPF_KRETPROBE(tls_read_done, int r) {
  __u64 id = bpf_get_current_pid_tgid(), n = 0;
  struct waiting *w = bpf_map_lookup_elem(&opening, &id);
  if (!w)
    return 0;
  if (r > 0 && w->got)
    bpf_probe_read_user(&n, sizeof(n), (void *)w->got);
  else if (r > 0)
    n = r;
  if (n)
    copy(OPENED | RECEIVED, w->conn, 0, 0, w->at, n, n);
  bpf_map_delete_elem(&opening, &id);
  return 0;
}

// Programs with AWS-LC and no functions of its own around it (rustls, so most in Rust, such as Codex) are read where each
// message of a connection is sealed and opened: agent-audit-core::aead finds the functions. They are of a library for any
// encryption, so what is no message of TLS is left alone. What is encrypted together with a message says that, and what
// is in it: version 1.3 always writes "text" (0x17) there and puts the real kind after the text. A connection has a key
// for each direction, so these are two connections here, and `Wire` finds which belong together.
#if defined(__TARGET_ARCH_x86)
#define ARG_5(c) ((c)->r8)
#define ARG_6(c) ((c)->r9)
#define ARG_7(c) on_stack(c, 1)
#define ARG_8(c) on_stack(c, 2)
#define ARG_9(c) on_stack(c, 3)
#define ARG_10(c) on_stack(c, 4)
#define ARG_12(c) on_stack(c, 6)
#define ARG_13(c) on_stack(c, 7)
#else
#define ARG_5(c) (((struct user_pt_regs *)(c))->regs[4])
#define ARG_6(c) (((struct user_pt_regs *)(c))->regs[5])
#define ARG_7(c) (((struct user_pt_regs *)(c))->regs[6])
#define ARG_8(c) (((struct user_pt_regs *)(c))->regs[7])
#define ARG_9(c) on_stack(c, 0)
#define ARG_10(c) on_stack(c, 1)
#define ARG_12(c) on_stack(c, 3)
#define ARG_13(c) on_stack(c, 4)
#endif
static __always_inline __u64 on_stack(struct pt_regs *c, int i) {
  __u64 v = 0;
  bpf_probe_read_user(&v, sizeof(v), (void *)(PT_REGS_SP(c) + i * 8));
  return v;
}

#define TEXT 0x17
#define ALERT 0x15
// What kind of message it is; `inner`: that is after the text. 0: no message of TLS.
static __always_inline __u8 kind_of(__u64 with, __u64 long_, bool *inner) {
  __u8 b[13] = {};
  *inner = long_ == 5;
  if (long_ == 5) {
    if (bpf_probe_read_user(b, 5, (void *)with) || b[0] != TEXT || b[1] != 3 || b[2] != 3)
      return 0;
    return TEXT;
  }
  // Its number, its kind, the version and how long it is.
  if (long_ != 13 || bpf_probe_read_user(b, 13, (void *)with) || b[9] != 3 || b[10] != 3)
    return 0;
  return b[8];
}
struct end {
  __u64 at, n;
  __u32 kind;
};
static long shorten(__u32 i, void *of) {
  struct end *e = of;
  __u8 b = 0;
  if (!e->n || bpf_probe_read_user(&b, 1, (void *)(e->at + e->n - 1)))
    return 1;
  e->n--;
  e->kind = b;
  return b != 0;
}
// The kind after the text. There can be zeros behind it, to hide how long the text is.
static __always_inline void to_end(struct end *e) {
  e->kind = 0;
  bpf_loop(16385, shorten, e, 0);
}
// A key is used for one direction of one connection. Its place in memory is given to the next one, but the part of the
// number used once that does not change (`nonce`) comes from the connection.
static __always_inline __u64 key_of(__u64 key, __u64 nonce) {
  __u32 fixed = 0;
  bpf_probe_read_user(&fixed, sizeof(fixed), (void *)nonce);
  return (__u64)fixed << 32 | (key & 0xffffffff);
}

static __always_inline int seal(__u64 key, __u64 nonce, __u64 at, __u64 n, __u64 with, __u64 with_n) {
  struct end e = {.at = at, .n = n};
  bool inner;
  if (!root() || !(e.kind = kind_of(with, with_n, &inner)))
    return 0;
  if (inner)
    to_end(&e);
  // The program says goodbye.
  if (e.kind == ALERT)
    return over(key_of(key, nonce));
  if (e.kind != TEXT || !e.n)
    return 0;
  return copy(OPENED | HALF, key_of(key, nonce), 0, 0, at, e.n, e.n);
}
SEC("uprobe")
int aead_seal(struct pt_regs *c) {
  return seal(PT_REGS_PARM1(c), ARG_5(c), ARG_7(c), ARG_8(c), ARG_9(c), ARG_10(c));
}
SEC("uprobe")
int aead_seal_scatter(struct pt_regs *c) {
  return seal(PT_REGS_PARM1(c), ARG_6(c), ARG_8(c), ARG_9(c), ARG_12(c), ARG_13(c));
}

struct unsealing {
  __u64 conn, at, got, n;
  __u32 inner;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, __u64);
  __type(value, struct unsealing);
} unsealing SEC(".maps");

static __always_inline int unseal(struct unsealing *u, __u64 key, __u64 nonce, __u64 with, __u64 with_n) {
  __u64 id = bpf_get_current_pid_tgid();
  bool inner;
  if (!root() || kind_of(with, with_n, &inner) != TEXT)
    return 0;
  u->conn = key_of(key, nonce);
  u->inner = inner;
  // `open` may call `open_gather` for the same message: the first one counts.
  bpf_map_update_elem(&unsealing, &id, u, u->got ? BPF_ANY : BPF_NOEXIST);
  return 0;
}
SEC("uprobe")
int aead_open(struct pt_regs *c) {
  struct unsealing u = {.at = PT_REGS_PARM2(c), .got = PT_REGS_PARM3(c)};
  return unseal(&u, PT_REGS_PARM1(c), ARG_5(c), ARG_9(c), ARG_10(c));
}
SEC("uprobe")
int aead_open_gather(struct pt_regs *c) {
  struct unsealing u = {.at = PT_REGS_PARM2(c), .n = ARG_6(c)};
  return unseal(&u, PT_REGS_PARM1(c), PT_REGS_PARM3(c), ARG_9(c), ARG_10(c));
}
static __always_inline int unsealed(int worked, bool whole) {
  __u64 id = bpf_get_current_pid_tgid();
  struct unsealing *u = bpf_map_lookup_elem(&unsealing, &id);
  struct end e = {.kind = TEXT};
  // `open_gather` inside `open`, which is not done yet.
  if (!u || (u->got && !whole))
    return 0;
  e.at = u->at;
  e.n = u->n;
  if (u->got)
    bpf_probe_read_user(&e.n, sizeof(e.n), (void *)u->got);
  if (worked == 1 && u->inner)
    to_end(&e);
  if (worked == 1 && e.kind == TEXT && e.n)
    copy(OPENED | RECEIVED | HALF, u->conn, 0, 0, e.at, e.n, e.n);
  bpf_map_delete_elem(&unsealing, &id);
  return 0;
}
SEC("uretprobe")
int BPF_KRETPROBE(aead_open_done, int worked) { return unsealed(worked, true); }
SEC("uretprobe")
int BPF_KRETPROBE(aead_open_gather_done, int worked) { return unsealed(worked, false); }

// Programs in Go bring their own encryption. Go passes values in registers of its own choice, and moves its stacks, so
// a return is seen at the instruction itself and never by a changed return address. `GO_SELF` is the goroutine: it can
// go on in another thread.
#if defined(__TARGET_ARCH_x86)
#define GO_1(c) ((c)->rax)
#define GO_2(c) ((c)->rbx)
#define GO_3(c) ((c)->rcx)
#define GO_SELF(c) ((c)->r14)
#else
#define GO_1(c) (((struct user_pt_regs *)(c))->regs[0])
#define GO_2(c) (((struct user_pt_regs *)(c))->regs[1])
#define GO_3(c) (((struct user_pt_regs *)(c))->regs[2])
#define GO_SELF(c) (((struct user_pt_regs *)(c))->regs[28])
#endif
struct goroutine {
  __u64 self, pid;
};
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct goroutine);
  __type(value, struct waiting);
} going SEC(".maps");

SEC("uprobe")
int go_write(struct pt_regs *c) {
  __u64 n = GO_3(c) & 0xffffffff;
  return n ? copy(OPENED, GO_1(c), 0, 0, GO_2(c), n, n) : 0;
}
SEC("uprobe")
int go_over(struct pt_regs *c) { return over(GO_1(c)); }
SEC("uprobe")
int go_read(struct pt_regs *c) {
  struct goroutine g = {.self = GO_SELF(c), .pid = bpf_get_current_pid_tgid() >> 32};
  struct waiting w = {.conn = GO_1(c), .at = GO_2(c)};
  if (root())
    bpf_map_update_elem(&going, &g, &w, BPF_ANY);
  return 0;
}
SEC("uprobe")
int go_read_done(struct pt_regs *c) {
  struct goroutine g = {.self = GO_SELF(c), .pid = bpf_get_current_pid_tgid() >> 32};
  struct waiting *w = bpf_map_lookup_elem(&going, &g);
  __s64 n = GO_1(c);
  if (!w)
    return 0;
  if (n > 0) {
    n &= 0xffffffff;
    copy(OPENED | RECEIVED, w->conn, 0, 0, w->at, n, n);
  }
  bpf_map_delete_elem(&going, &g);
  return 0;
}

// ---- System calls ----
//
// Many sandboxes of cloud agents, and older kernels on ARM, refuse the programs above that watch a function of the kernel
// (`fentry`, `fexit`), and allow the ones that watch its tracepoints. These say the same from the system calls, after the
// kernel did what was asked. Where it still has the file or the socket they ask the kernel, not the program. A name of
// something that is gone or new comes from the program's memory, with the folder it starts in.
// Not seen here: what goes through io_uring, and the calls of 32-bit programs. Then the recording says that it is not
// complete (`K_BLIND`).

#define AT_FDCWD (-100)
#define TS_COMPAT 2
#define EINPROGRESS 115
#define MSG_PEEK 2

struct asked {
  __u64 a[5];
  __u32 nr;
};
static __always_inline void ask(struct asked *q, void *regs) {
  struct pt_regs___call *r = regs;
#if defined(__TARGET_ARCH_x86)
  q->nr = BPF_CORE_READ(r, orig_ax);
  q->a[0] = BPF_CORE_READ(r, di);
  q->a[1] = BPF_CORE_READ(r, si);
  q->a[2] = BPF_CORE_READ(r, dx);
  q->a[3] = BPF_CORE_READ(r, r10);
  q->a[4] = BPF_CORE_READ(r, r8);
#else
  q->nr = BPF_CORE_READ(r, syscallno);
  q->a[0] = BPF_CORE_READ(r, orig_x0);
  q->a[1] = BPF_CORE_READ(r, regs[1]);
  q->a[2] = BPF_CORE_READ(r, regs[2]);
  q->a[3] = BPF_CORE_READ(r, regs[3]);
  q->a[4] = BPF_CORE_READ(r, regs[4]);
#endif
}

// Its numbers mean other calls.
static __always_inline bool other_numbers(void) {
#if defined(__TARGET_ARCH_x86)
  return BPF_CORE_READ((struct task_struct *)bpf_get_current_task(), thread_info.status) & TS_COMPAT;
#else
  return false;
#endif
}

// Whether nobody else has the file open.
static __always_inline bool last_one(struct file *f) {
  if (bpf_core_field_exists(f->f_ref))
    return BPF_CORE_READ(f, f_ref.refcnt.counter) == 0;
  return BPF_CORE_READ((struct file___counted *)f, f_count.counter) == 1;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(on_call, void *regs, long nr) {
  struct asked q;
  struct file *f;
  __u32 fd;
  if (!root() || other_numbers())
    return 0;
  if (nr != __NR_close && nr != __NR_dup3
#ifdef __NR_dup2
      && nr != __NR_dup2
#endif
  )
    return 0;
  ask(&q, regs);
  // `dup2` closes what had the number before.
  fd = nr == __NR_close ? q.a[0] : q.a[1];
  if (nr != __NR_close && fd == (__u32)q.a[0])
    return 0;
  f = file_of(fd);
  return f && last_one(f) ? closed(f) : 0;
}

// For the kernel a function of its own, which it checks once.
__noinline int path_at(__u64 dentry, __u32 kind, __u32 a) { return path(kind, (struct dentry *)dentry, a); }

// A name can go through a folder the program has open: `/proc/self/fd/10/notes.txt`. Claude Code writes files that way. The
// folder is asked for now, because by the time the event is read it is closed. Returns where the rest of the name begins.
static __always_inline __u32 through(const char *name, int *folder) {
  static const char before[] = "/proc/self/fd/";
  __u32 fd = 0;
  for (int i = 0; i < 14; i++)
    if (name[i] != before[i])
      return 0;
  for (int i = 14; i < 21; i++) {
    if (name[i] == '/' && i > 14) {
      *folder = fd;
      return i + 1;
    }
    if (name[i] < '0' || name[i] > '9')
      return 0;
    fd = fd * 10 + (name[i] - '0');
  }
  return 0;
}

// `v` is what the event says beside the name. With `kernels` the name is in the kernel's memory, not the program's.
__noinline int name_at(__u32 kind, int folder, __u64 at, __u32 v, bool kernels) {
  __u32 r = root();
  struct event *e;
  char first[24] = {};
  long n;
  if (!r || (kernels ? bpf_probe_read_kernel_str(first, sizeof(first), (void *)at)
                     : bpf_probe_read_user_str(first, sizeof(first), (void *)at)) < 0)
    return 0;
  n = through(first, &folder);
  at += n;
  if (n || first[0] != '/') {
    struct file *f;
    struct dentry *d;
    if (folder == AT_FDCWD)
      d = BPF_CORE_READ((struct task_struct *)bpf_get_current_task(), fs, pwd.dentry);
    else if ((f = file_of(folder)))
      d = BPF_CORE_READ(f, f_path.dentry);
    else
      return 0;
    path_at((__u64)d, K_DIR, 0);
  }
  if (!(e = slot(sizeof(*e))))
    return 0;
  fill(&e->h, K_NAME, r);
  e->h.a = kind;
  e->h.b = v;
  n = kernels ? bpf_probe_read_kernel_str(e->data, sizeof(e->data), (void *)at)
              : bpf_probe_read_user_str(e->data, sizeof(e->data), (void *)at);
  e->h.len = n > 0 ? n - 1 : 0;
  bpf_ringbuf_submit(e, 0);
  return 0;
}
static __always_inline int named(__u32 kind, int folder, __u64 at, __u32 v) {
  return name_at(kind, folder, at, v, false);
}

// The kernel said no (EPERM, EACCES), and it was asked for reading. That a file is not there is no refusal.
static __always_inline bool refused(long ret, __u64 flags) { return (ret == -1 || ret == -13) && (flags & 3) != 1; }

// Every way to open a file by its name ends in this function, which has another name from kernel 7.0 on.
SEC("fexit/do_filp_open")
int BPF_PROG(on_refused, int folder, struct filename *n, const struct open_flags *o) {
  __u64 file = 0;
  if (!root())
    return 0;
  bpf_get_func_ret(ctx, &file);
  return refused((long)file, BPF_CORE_READ(o, open_flag))
             ? name_at(K_REFUSED, folder, (__u64)BPF_CORE_READ(n, name), 0, true)
             : 0;
}

static __always_inline int changed(__u32 fd, __u32 v) {
  struct file *f = file_of(fd);
  return f && v ? path_at((__u64)BPF_CORE_READ(f, f_path.dentry), K_ATTR, v) : 0;
}
static __always_inline __u32 owner(__u32 user, __u32 group) { return (user + 1 ? 2 : 0) | (group + 1 ? 4 : 0); }

SEC("tp_btf/sys_exit")
int BPF_PROG(on_called, void *regs, long ret) {
  struct asked q;
  __u64 *a = q.a;
  __u32 r = root();
  struct file *f;
  if (other_numbers())
    return plain(K_BLIND, 0, 0);
  if (ret < 0) {
    __u64 how = 0;
    if (!r || (ret != -1 && ret != -13))
      return 0;
    ask(&q, regs);
    switch (q.nr) {
#ifdef __NR_open
    case __NR_open:
      return refused(ret, a[1]) ? named(K_REFUSED, AT_FDCWD, a[0], 0) : 0;
#endif
    case __NR_openat:
      return refused(ret, a[2]) ? named(K_REFUSED, a[0], a[1], 0) : 0;
    case __NR_openat2:
      bpf_probe_read_user(&how, sizeof(how), (void *)a[2]);
      return refused(ret, how) ? named(K_REFUSED, a[0], a[1], 0) : 0;
    }
    return 0;
  }
  ask(&q, regs);
  switch (q.nr) {
#ifdef __NR_open
  case __NR_open:
  case __NR_creat:
#endif
  case __NR_openat:
  case __NR_openat2:
    // Also by a program outside the agent's tree: it may read what the agent wrote.
    f = file_of(ret);
    return f ? opened(f) : 0;
  }
  if (!r)
    return 0;
  switch (q.nr) {
#ifdef __NR_open
  case __NR_unlink:
    return named(K_UNLINK, AT_FDCWD, a[0], 0);
  case __NR_rmdir:
    return named(K_RMDIR, AT_FDCWD, a[0], 0);
  case __NR_mkdir:
    return named(K_MKDIR, AT_FDCWD, a[0], 0);
  case __NR_link:
    return named(K_LINK, AT_FDCWD, a[1], 0);
  case __NR_symlink:
    return named(K_SYMLINK, AT_FDCWD, a[1], 0);
  case __NR_mknod:
    return named(K_MKNOD, AT_FDCWD, a[0], 0);
  case __NR_rename:
    named(K_FROM, AT_FDCWD, a[0], 0);
    named(K_TO, AT_FDCWD, a[1], 0);
    return plain(K_RENAMED, 0, 0);
  case __NR_chmod:
    return named(K_ATTR, AT_FDCWD, a[0], 1 | (__u32)a[1] << 8);
  case __NR_chown:
  case __NR_lchown:
    return named(K_ATTR, AT_FDCWD, a[0], owner(a[1], a[2]));
#endif
  case __NR_unlinkat: // 0x200 is AT_REMOVEDIR.
    return named(a[2] & 0x200 ? K_RMDIR : K_UNLINK, a[0], a[1], 0);
  case __NR_mkdirat:
    return named(K_MKDIR, a[0], a[1], 0);
  case __NR_linkat:
    return named(K_LINK, a[2], a[3], 0);
  case __NR_symlinkat:
    return named(K_SYMLINK, a[1], a[2], 0);
  case __NR_mknodat:
    return named(K_MKNOD, a[0], a[1], 0);
  case __NR_renameat:
  case __NR_renameat2:
    named(K_FROM, a[0], a[1], 0);
    named(K_TO, a[2], a[3], 0);
    return plain(K_RENAMED, 0, 0);
  case __NR_fchmodat:
  case 452: // fchmodat2, which the headers of older systems do not have.
    return named(K_ATTR, a[0], a[1], 1 | (__u32)a[2] << 8);
  case __NR_fchmod:
    return changed(a[0], 1 | (__u32)a[1] << 8);
  case __NR_fchownat:
    return named(K_ATTR, a[0], a[1], owner(a[2], a[3]));
  case __NR_fchown:
    return changed(a[0], owner(a[1], a[2]));
  case __NR_truncate:
    return named(K_ATTR, AT_FDCWD, a[0], 8);
  case __NR_ftruncate:
    return changed(a[0], 8);
  case __NR_io_uring_setup:
    return plain(K_BLIND, 1, 0);
  }
  return 0;
}

SEC("tp_btf/signal_generate")
int BPF_PROG(on_signalled, int sig, struct kernel_siginfo *info, struct task_struct *t, int group, int result) {
  // 0 and 1 stand for a sender without more to say: a program, or the kernel. Of the others the kernel's have a code
  // above zero, and a program's `kill`, `sigqueue` and `tgkill` have these.
  int code = (__u64)info > 1 ? BPF_CORE_READ(info, si_code) : (__u64)info == 1;
  return code == 0 || code == -1 || code == -6 ? plain(K_SIGNAL, BPF_CORE_READ(t, tgid), sig) : 0;
}

static __always_inline struct socket *socket_of(__u32 fd) {
  struct file *f = file_of(fd);
  if (!f || (BPF_CORE_READ(f, f_path.dentry, d_inode, i_mode) & S_IFMT) != 0140000)
    return 0;
  return BPF_CORE_READ(f, private_data);
}

SEC("tp_btf/sys_exit")
int BPF_PROG(on_called_net, void *regs, long ret) {
  struct asked q;
  struct socket *s;
  struct sock *k;
  if (!root() || other_numbers())
    return 0;
  ask(&q, regs);
  if (q.nr != __NR_connect && q.nr != __NR_bind && q.nr != __NR_listen && q.nr != __NR_sendto)
    return 0;
  if (!(s = socket_of(q.a[0])))
    return 0;
  k = BPF_CORE_READ(s, sk);
  if (q.nr == __NR_connect) {
    __u16 family = BPF_CORE_READ(k, __sk_common.skc_family);
    char to[28] = {};
    forget((__u64)k, 0);
    // Where the kernel really went. It forgets it when nobody answers.
    *(__u16 *)to = family;
    *(__u16 *)(to + 2) = BPF_CORE_READ(k, __sk_common.skc_dport);
    if (family == 2)
      *(__u32 *)(to + 4) = BPF_CORE_READ(k, __sk_common.skc_daddr);
    else if (family == 10)
      bpf_core_read(to + 8, 16, &k->__sk_common.skc_v6_daddr);
    if ((ret == 0 || ret == -EINPROGRESS) && (family == 2 || family == 10) && *(__u16 *)(to + 2))
      return net(K_CONNECT, s, to, sizeof(to));
    return net_from(K_CONNECT, s, (void *)q.a[1], q.a[2], true);
  }
  if (ret < 0)
    return 0;
  if (q.nr == __NR_bind)
    return net_from(K_BIND, s, (void *)q.a[1], q.a[2], true);
  return q.nr == __NR_listen ? listens(s) : 0;
}

struct part {
  __u64 at, n;
};
struct message {
  __u64 name;
  __u32 name_len, pad;
  __u64 parts, count, control, control_len;
  __u32 flags, pad2;
  __u32 done, pad3; // Only in a list of messages.
};

// What a call sent or received. `m` is what it was asked with: one buffer, or a list of them.
struct moved {
  struct call c;
  __u64 parts, count, left;
};

static __always_inline int move_parts(struct moved *v) {
  for (__u32 i = 0; i < 3; i++) {
    struct part p = {};
    if (i >= v->count || bpf_probe_read_user(&p, sizeof(p), (void *)(v->parts + i * sizeof(p))))
      break;
    if (p.n > v->left)
      p.n = v->left;
    if (!p.n && i)
      break;
    v->c.at = p.at;
    v->c.n = p.n;
    copy_call(&v->c);
    v->c.all = 0;
    v->left -= p.n;
  }
  return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(on_moved, void *regs, long ret) {
  struct asked q;
  struct moved v = {};
  struct message m = {};
  struct socket *s;
  struct sock *k;
  bool sends = false, one = false, buffers = false, many = false;
  if (ret <= 0 || !root() || other_numbers())
    return 0;
  ask(&q, regs);
  switch (q.nr) {
  case __NR_write:
  case __NR_sendto:
  case __NR_sendfile:
    sends = true;
  case __NR_read:
  case __NR_recvfrom:
    one = true;
    break;
  case __NR_writev:
    sends = true;
  case __NR_readv:
    buffers = true;
    break;
  case __NR_sendmmsg:
    many = true;
  case __NR_sendmsg:
    sends = true;
    break;
  case __NR_recvmmsg:
    many = true;
  case __NR_recvmsg:
    break;
  default:
    return 0;
  }
  // The same bytes are received again.
  if ((q.nr == __NR_recvfrom && q.a[3] & MSG_PEEK) || (q.nr == __NR_recvmsg && q.a[2] & MSG_PEEK) ||
      (q.nr == __NR_recvmmsg && q.a[3] & MSG_PEEK))
    return 0;
  if (!(s = socket_of(q.a[0])))
    return 0;
  k = BPF_CORE_READ(s, sk);
  v.c.conn = v.c.k = (__u64)k;
  v.c.a = sends ? 0 : RECEIVED;
  v.c.user = 1;
  v.c.all = v.left = ret;
  if (one) {
    if (q.nr == __NR_sendto && q.a[4]) {
      v.c.name = q.a[4];
      net_from(K_SEND, s, (void *)q.a[4], 28, true);
    }
    v.c.at = q.a[1];
    v.c.n = q.nr == __NR_sendfile ? 0 : ret;
    return internet(k) ? copy_call(&v.c) : 0;
  }
  if (buffers) {
    v.parts = q.a[1];
    v.count = q.a[2];
    return internet(k) ? move_parts(&v) : 0;
  }
  // The two questions for a name, one for each kind of address, are sent as a list.
  for (__u32 i = 0; i < 2; i++) {
    if (i && (!many || ret < 2))
      break;
    if (bpf_probe_read_user(&m, many ? sizeof(m) : 56, (void *)(q.a[1] + i * sizeof(m))))
      break;
    if (many)
      v.c.all = v.left = m.done;
    v.c.name = sends ? m.name : 0;
    if (v.c.name)
      net_from(K_SEND, s, (void *)m.name, m.name_len, true);
    v.parts = m.parts;
    v.count = m.count;
    if (internet(k))
      move_parts(&v);
  }
  return 0;
}
