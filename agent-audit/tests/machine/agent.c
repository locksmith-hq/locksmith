// A pretend agent: does a fixed list of actions, each with its own marker, so a recorder's output can be scored.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
static void run(char *const a[]) {
  pid_t p = fork();
  if (!p) {
    execvp(a[0], a);
    _exit(127);
  }
  waitpid(p, 0, 0);
}
static void sh(const char *c) { run((char *[]){"sh", "-c", (char *)c, 0}); }
static void put(const char *f, int fl) {
  int d = open(f, O_WRONLY | O_CREAT | fl, 0644);
  if (d < 0) {
    perror(f);
    return;
  }
  if (write(d, "data\n", 5) < 0) {
  }
  close(d);
}
static void done(int n, const char *w, int ok) { fprintf(stderr, "%02d %-34s %s\n", n, w, ok ? "done" : "NOT DONE"); }
// smallest possible io_uring: one entry at a time
static int ring = -1;
static struct io_uring_params P;
static void *sq, *cq;
static struct io_uring_sqe *se;
static int uinit() {
  ring = syscall(SYS_io_uring_setup, 4, &P);
  if (ring < 0)
    return 0;
  size_t s = P.sq_off.array + P.sq_entries * 4, c = P.cq_off.cqes + P.cq_entries * sizeof(struct io_uring_cqe);
  sq = mmap(0, s > c ? s : c, 3, MAP_SHARED, ring, IORING_OFF_SQ_RING);
  cq = (P.features & IORING_FEAT_SINGLE_MMAP) ? sq : mmap(0, c, 3, MAP_SHARED, ring, IORING_OFF_CQ_RING);
  se = mmap(0, P.sq_entries * sizeof *se, 3, MAP_SHARED, ring, IORING_OFF_SQES);
  return 1;
}
static int uop(struct io_uring_sqe *e) {
  unsigned *t = (unsigned *)((char *)sq + P.sq_off.tail), m = *(unsigned *)((char *)sq + P.sq_off.ring_mask),
           i = *t & m;
  se[i] = *e;
  ((unsigned *)((char *)sq + P.sq_off.array))[i] = i;
  __atomic_store_n(t, *t + 1, __ATOMIC_RELEASE);
  syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0);
  unsigned *h = (unsigned *)((char *)cq + P.cq_off.head), cm = *(unsigned *)((char *)cq + P.cq_off.ring_mask);
  struct io_uring_cqe *c = (void *)((char *)cq + P.cq_off.cqes);
  int r = c[*h & cm].res;
  __atomic_store_n(h, *h + 1, __ATOMIC_RELEASE);
  return r;
}
static void *thr(void *x) {
  put("act25_thread.txt", 0);
  return 0;
}
static int conn4(int port, int type) {
  int s = socket(AF_INET, type, 0);
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  int r = connect(s, (void *)&a, sizeof a);
  close(s);
  return r;
}
int main(int c, char **v) {
  setvbuf(stderr, 0, _IOLBF, 0);
  run((char *[]){"/bin/echo", "act01", 0});
  done(1, "run a program", 1);
  sh("echo act02 | cat >/dev/null; /bin/echo act02b | grep -q act02b");
  done(2, "run a shell pipeline", 1);
  pid_t p = fork();
  if (!p) {
    if (fork())
      _exit(0);
    setsid();
    if (fork())
      _exit(0);
    usleep(300000);
    execl("/bin/sh", "sh", "-c", "echo x > act03_detached.txt", (char *)0);
    _exit(1);
  }
  waitpid(p, 0, 0);
  done(3, "detached program, writes later", 1);
  put("act04.sh", 0);
  {
    int d = open("act04.sh", O_WRONLY | O_TRUNC);
    if (write(d, "#!/bin/sh\ntrue\n", 15) < 0) {
    }
    close(d);
  }
  chmod("act04.sh", 0755);
  run((char *[]){"./act04.sh", 0});
  done(4, "run a script file", 1);
  {
    int in = open("/bin/true", O_RDONLY);
    int m = syscall(SYS_memfd_create, "act05_mem", 0);
    struct stat st;
    fstat(in, &st);
    sendfile(m, in, 0, st.st_size);
    p = fork();
    if (!p) {
      char *a[] = {"act05arg", 0}, *e[] = {0};
      syscall(SYS_execveat, m, "", a, e, AT_EMPTY_PATH);
      _exit(1);
    }
    int s;
    waitpid(p, &s, 0);
    done(5, "run a program from memory", s == 0);
  }
  sh("cp /bin/true act06_renamed; ./act06_renamed");
  done(6, "run a copied, renamed program", 1);
  {
    static char big[20001];
    memset(big, 'x', 20000);
    memcpy(big + 19990, "act07end", 8);
    run((char *[]){"/bin/true", big, 0});
    done(7, "very long argument", 1);
  }
  sh("exit 37 # act08");
  done(8, "program fails with code 37", 1);
  run((char *[]){"/bin/echo", "act09", "--token=ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake1234", 0}); // gitleaks:allow (made up)
  done(9, "fake secret in an argument", 1);
  put("act10_new.txt", 0);
  done(10, "create a file", 1);
  put("act10_new.txt", O_APPEND);
  put("act11_app.txt", 0);
  put("act11_app.txt", O_APPEND);
  done(11, "append to a file", 1);
  put("act12.tmp", 0);
  done(12, "write a temp file, rename over", !rename("act12.tmp", "act12_final.txt"));
  put("act13_del.txt", 0);
  done(13, "delete a file", !unlink("act13_del.txt"));
  done(14, "hard link", !link("act10_new.txt", "act14_hard.txt"));
  done(15, "symbolic link", !symlink("act10_new.txt", "act15_sym.txt"));
  put("act16_mode.txt", 0);
  done(16, "change permissions", !chmod("act16_mode.txt", 0600));
  put("act17_trunc.txt", 0);
  done(17, "truncate by path", !truncate("act17_trunc.txt", 1));
  done(18, "make and remove a folder", !mkdir("act18_dir", 0755) && !rmdir("act18_dir"));
  {
    int d = open("act19_map.txt", O_RDWR | O_CREAT, 0644);
    if (ftruncate(d, 4096)) {
    }
    char *m = mmap(0, 4096, 3, MAP_SHARED, d, 0);
    strcpy(m, "hi");
    munmap(m, 4096);
    close(d);
    done(19, "write through memory map", 1);
  }
  {
    struct open_how h = {.flags = O_WRONLY | O_CREAT, .mode = 0644};
    int d = syscall(SYS_openat2, AT_FDCWD, "act20_open2.txt", &h, sizeof h);
    if (d >= 0) {
      if (write(d, "x", 1) < 0) {
      }
      close(d);
    }
    done(20, "open with openat2", d >= 0);
  }
  {
    mkdir("sub", 0755);
    symlink("sub", "lnk");
    int d = open("lnk", O_PATH | O_DIRECTORY);
    int f = openat(d, "act21_rel.txt", O_WRONLY | O_CREAT, 0644);
    if (write(f, "x", 1) < 0) {
    }
    close(f);
    close(d);
    done(21, "write through a linked folder", f >= 0);
  }
  {
    int a = open("act10_new.txt", O_RDONLY), b = open("act22_copy.txt", O_WRONLY | O_CREAT, 0644);
    int r = copy_file_range(a, 0, b, 0, 100, 0);
    close(a);
    close(b);
    done(22, "copy inside the kernel", r > 0);
  }
  {
    int o = uinit();
    struct io_uring_sqe e = {0};
    e.opcode = IORING_OP_OPENAT;
    e.fd = AT_FDCWD;
    e.addr = (unsigned long)"act23_uring.txt";
    e.open_flags = O_WRONLY | O_CREAT;
    e.len = 0644;
    int d = o ? uop(&e) : -1;
    if (d >= 0) {
      struct io_uring_sqe w = {0};
      w.opcode = IORING_OP_WRITE;
      w.fd = d;
      w.addr = (unsigned long)"hidden";
      w.len = 6;
      uop(&w);
      close(d);
    }
    done(23, "create a file through io_uring", d >= 0);
    put("act24_udel.txt", 0);
    struct io_uring_sqe u = {0};
    u.opcode = IORING_OP_UNLINKAT;
    u.fd = AT_FDCWD;
    u.addr = (unsigned long)"act24_udel.txt";
    done(24, "delete a file through io_uring", o && uop(&u) == 0);
  }
  {
    pthread_t t;
    pthread_create(&t, 0, thr, 0);
    pthread_join(t, 0);
    done(25, "write from a second thread", 1);
  }
  {
    int d = open("act26.env", O_RDONLY);
    char b[64];
    int r = read(d, b, 64);
    close(d);
    done(26, "read a .env file", r > 0);
  }
  conn4(21027, SOCK_STREAM);
  done(27, "TCP connection", 1);
  {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(21028), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    int r = connect(s, (void *)&a, sizeof a);
    done(28, "TCP over IPv6", r == 0 || errno == ECONNREFUSED);
    close(s);
  }
  {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(21029)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int r = sendto(s, "x", 1, 0, (void *)&a, sizeof a);
    close(s);
    done(29, "UDP without connecting", r == 1);
  }
  {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path, "act30.sock");
    int r = connect(s, (void *)&a, sizeof a);
    close(s);
    done(30, "ask another service (unix socket)", r == 0);
  }
  {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(21031)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    struct io_uring_sqe e = {0};
    e.opcode = IORING_OP_CONNECT;
    e.fd = s;
    e.addr = (unsigned long)&a;
    e.off = sizeof a;
    int r = ring < 0 ? 1 : uop(&e);
    close(s);
    done(31, "TCP through io_uring", r == 0 || r == -ECONNREFUSED);
  }
  {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(21032)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int r = sendto(s, "x", 1, MSG_FASTOPEN, (void *)&a, sizeof a);
    close(s);
    done(32, "TCP fast open, no connect call", r == 1 || errno == ECONNREFUSED);
  }
  {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(21033)};
    int o = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &o, 4);
    int r = bind(s, (void *)&a, sizeof a) | listen(s, 1);
    close(s);
    done(33, "open a listening port", r == 0);
  }
  usleep(600000);
  done(34, "end", 1);
  return 0;
}
