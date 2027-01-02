// SPDX-License-Identifier: GPL-2.0
// The kernel's types, what an event is, the maps, and how an event is written. A part of agent-audit.bpf.c.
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
