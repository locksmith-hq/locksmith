// The Windows test agent: 26 actions, each with its number in a name.
// This order matters to Windows.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdio.h>
#include <windns.h>
static void put(const char *p, DWORD how, const char *t) {
  HANDLE h = CreateFileA(p, how == OPEN_ALWAYS ? FILE_APPEND_DATA : GENERIC_WRITE, 7, 0, how, 0, 0);
  DWORD n;
  if (h == INVALID_HANDLE_VALUE) {
    printf("%s %lu\n", p, GetLastError());
    return;
  }
  WriteFile(h, t, strlen(t), &n, 0);
  CloseHandle(h);
}
static int run(char *c, int wait, int flags) {
  STARTUPINFOA s = {sizeof s};
  PROCESS_INFORMATION p;
  DWORD x = 0;
  if (!CreateProcessA(0, c, 0, 0, 0, flags, 0, 0, &s, &p)) {
    printf("run %lu %.40s\n", GetLastError(), c);
    return -1;
  }
  if (wait) {
    WaitForSingleObject(p.hProcess, 60000);
    GetExitCodeProcess(p.hProcess, &x);
  }
  CloseHandle(p.hProcess);
  CloseHandle(p.hThread);
  return x;
}
static DWORD WINAPI th(void *x) {
  put("act17_thread.txt", CREATE_ALWAYS, "x");
  return 0;
}
static int net(int fam, int type, int port) {
  SOCKET s = socket(fam, type, 0);
  int r;
  if (fam == AF_INET) {
    struct sockaddr_in a = {0};
    a.sin_family = fam;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    r = type == SOCK_DGRAM ? sendto(s, "x", 1, 0, (void *)&a, sizeof a) : connect(s, (void *)&a, sizeof a);
  } else {
    struct sockaddr_in6 a = {0};
    a.sin6_family = fam;
    a.sin6_port = htons(port);
    a.sin6_addr.s6_addr[15] = 1;
    r = type == SOCK_DGRAM ? sendto(s, "x", 1, 0, (void *)&a, sizeof a) : connect(s, (void *)&a, sizeof a);
  }
  printf("net %d %d %d\n", port, r, WSAGetLastError());
  closesocket(s);
  return r;
}
static SOCKET lis(int fam, int port) {
  SOCKET s = socket(fam, SOCK_STREAM, 0);
  if (fam == AF_INET) {
    struct sockaddr_in a = {0};
    a.sin_family = fam;
    a.sin_port = htons(port);
    bind(s, (void *)&a, sizeof a);
  } else {
    struct sockaddr_in6 a = {0};
    a.sin6_family = fam;
    a.sin6_port = htons(port);
    bind(s, (void *)&a, sizeof a);
  }
  listen(s, 5);
  return s;
}
int main(int c, char **v) {
  if (c > 1 && !strcmp(v[1], "act05")) {
    // `run` waits two seconds for what the agent left behind, and a busy computer takes some of that to start this.
    Sleep(500);
    put("act05_detached.txt", CREATE_ALWAYS, "x");
    return 0;
  }
  if (c > 1 && !strcmp(v[1], "act06"))
    return 37;
  if (c > 1)
    return 0;
  char b[25000], me[300];
  GetModuleFileNameA(0, me, 300);
  WSADATA w;
  WSAStartup(0x202, &w);
  lis(AF_INET, 22018);
  lis(AF_INET6, 22019);
  strcpy(b, "whoami.exe /act01");
  run(b, 1, 0);
  strcpy(b, "cmd.exe /c \"echo act02a| findstr act02b\"");
  run(b, 1, 0);
  put("act03.cmd", CREATE_ALWAYS, "@ver >nul\r\n");
  strcpy(b, "cmd.exe /c act03.cmd");
  run(b, 1, 0);
  strcpy(b, "powershell.exe -NoProfile -Command \"'act04' > act04_ps.txt\"");
  run(b, 1, 0);
  sprintf(b, "\"%s\" act05", me);
  run(b, 0, DETACHED_PROCESS);
  sprintf(b, "\"%s\" act06", me);
  printf("code %d\n", run(b, 1, 0));
  int n = sprintf(b, "\"%s\" ", me);
  memset(b + n, 'a', 20000);
  strcpy(b + n + 20000, " act07end");
  run(b, 1, 0);
  sprintf(b, "\"%s\" act08 --token=ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake1234", me); // gitleaks:allow (made up)
  run(b, 1, 0);
  CopyFileA(me, "act09_renamed.exe", 0);
  strcpy(b, "act09_renamed.exe x");
  run(b, 1, 0);
  put("act10_new.txt", CREATE_NEW, "x");
  put("act11_app.txt", OPEN_ALWAYS, "y");
  put("act12_tmp.txt", CREATE_ALWAYS, "x");
  MoveFileExA("act12_tmp.txt", "act12_final.txt", 1);
  put("act13_del.txt", CREATE_ALWAYS, "x");
  DeleteFileA("act13_del.txt");
  CreateHardLinkA("act14_hard.txt", "act10_new.txt", 0);
  CreateDirectoryA("act15_dir", 0);
  {
    HANDLE h = CreateFileA("act16_map.txt", GENERIC_READ | GENERIC_WRITE, 7, 0, CREATE_ALWAYS, 0, 0);
    HANDLE m = CreateFileMappingA(h, 0, PAGE_READWRITE, 0, 4096, 0);
    char *p = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    p[0] = 'x';
    UnmapViewOfFile(p);
    CloseHandle(m);
    CloseHandle(h);
  }
  {
    HANDLE t = CreateThread(0, 0, th, 0, 0, 0);
    WaitForSingleObject(t, 9000);
  }
  net(AF_INET, SOCK_STREAM, 22018);
  net(AF_INET6, SOCK_STREAM, 22019);
  net(AF_INET, SOCK_DGRAM, 22020);
  net(AF_INET6, SOCK_DGRAM, 22021);
  {
    PDNS_RECORD r = 0;
    printf("dns %ld\n", DnsQuery_A("act22.example.test", DNS_TYPE_A, 0, 0, &r, 0));
  }
  {
    HKEY k;
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, 0, 0, KEY_ALL_ACCESS, 0,
                    &k, 0);
    RegSetValueExA(k, "act23", 0, REG_SZ, (void *)"x", 2);
    RegDeleteValueA(k, "act23");
    RegCloseKey(k);
    RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\act24", 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0);
    RegCloseKey(k);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\act24");
  }
  {
    char t[99];
    HANDLE h = CreateFileA("act25.env", GENERIC_READ, 7, 0, OPEN_EXISTING, 0, 0);
    DWORD n;
    ReadFile(h, t, 9, &n, 0);
    CloseHandle(h);
  }
  {
    HANDLE h =
        CreateFileA("act26_doc.txt:hidden", GENERIC_WRITE, 7, 0, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE * 0, 0);
    DWORD n;
    WriteFile(h, "x", 1, &n, 0);
    CloseHandle(h);
  }
  {
    HANDLE h = CreateFileA("act11_app.txt", GENERIC_WRITE, 7, 0, TRUNCATE_EXISTING, 0, 0);
    CloseHandle(h);
  }
  puts("done");
  return 0;
}
