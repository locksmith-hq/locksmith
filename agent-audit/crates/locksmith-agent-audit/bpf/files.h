// SPDX-License-Identifier: GPL-2.0
// Files that are opened, changed and removed. A part of agent-audit.bpf.c.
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
