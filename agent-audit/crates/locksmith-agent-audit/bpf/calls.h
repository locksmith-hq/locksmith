// SPDX-License-Identifier: GPL-2.0
// The same from the system calls, where the kernel refuses to watch its functions. A part of agent-audit.bpf.c.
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
