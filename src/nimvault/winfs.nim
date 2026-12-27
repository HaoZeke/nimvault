## Operations on a single directory entry. A name passed to NtCreateFile
## is relative to the checked parent. No component may be a reparse point.
## Keep private files private from the instant they are created.

import std/strutils

{.passL: "-lntdll -ladvapi32".}

const
  ONoFollow* = 0x40000000.cint
  ODirectory* = 0x20000000.cint
  privateDir = 0x10000000.cint
  lockEntry = 0x08000000.cint
  deleteEntry = 0x04000000.cint

{.emit: """/*INCLUDESECTION*/
#include <stdint.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <process.h>

static int nv_nt_error(NTSTATUS st) {
  switch ((ULONG)st) {
  case 0xC0000034u: case 0xC000003Au: errno = ENOENT; break;
  case 0xC0000035u: errno = EEXIST; break;
  case 0xC0000103u: errno = ENOTDIR; break;
  case 0xC00000BAu: errno = EISDIR; break;
  case 0xC0000022u: case 0xC0000043u: errno = EACCES; break;
  case 0xC00000D4u: errno = EXDEV; break;
  case 0xC0000106u: errno = ENAMETOOLONG; break;
  case 0x8000002Du: errno = ELOOP; break;
  default: errno = EIO; break;
  }
  return -1;
}

typedef struct {
  TOKEN_USER *user;
  PACL acl;
  SECURITY_DESCRIPTOR sd;
} nv_owner;

static void nv_free_owner(nv_owner *o) {
  free(o->acl);
  free(o->user);
}

/* Use the SID from the process token. The ACL is part of the create call,
   before a second process can open the new file. */
static int nv_init_owner(nv_owner *o) {
  HANDLE token;
  DWORD size = 0;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 0;
  GetTokenInformation(token, TokenUser, NULL, 0, &size);
  o->user = size ? (TOKEN_USER *)malloc(size) : NULL;
  int ok = o->user && GetTokenInformation(token, TokenUser, o->user, size, &size);
  CloseHandle(token);
  if (!ok) return 0;
  PSID sid = o->user->User.Sid;
  size = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + GetLengthSid(sid);
  o->acl = (PACL)malloc(size);
  return o->acl && InitializeAcl(o->acl, size, ACL_REVISION) &&
    AddAccessAllowedAceEx(o->acl, ACL_REVISION,
      OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, FILE_ALL_ACCESS, sid) &&
    InitializeSecurityDescriptor(&o->sd, SECURITY_DESCRIPTOR_REVISION) &&
    SetSecurityDescriptorOwner(&o->sd, sid, FALSE) &&
    SetSecurityDescriptorDacl(&o->sd, TRUE, o->acl, FALSE) &&
    SetSecurityDescriptorControl(&o->sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
}

static int nv_owner_check(HANDLE file, nv_owner *o, int restrict_acl) {
  PSID owner = NULL;
  PSECURITY_DESCRIPTOR desc = NULL;
  DWORD rc = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                             &owner, NULL, NULL, NULL, &desc);
  int ok = rc == ERROR_SUCCESS && owner && EqualSid(owner, o->user->User.Sid);
  if (desc) LocalFree(desc);
  if (ok && restrict_acl)
    ok = SetSecurityInfo(file, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
      NULL, NULL, o->acl, NULL) == ERROR_SUCCESS;
  return ok;
}

static int nv_owned(int fd, int restrict_acl) {
  nv_owner o = {0};
  HANDLE h = (HANDLE)_get_osfhandle(fd);
  int ok = h != INVALID_HANDLE_VALUE && nv_init_owner(&o) &&
    nv_owner_check(h, &o, restrict_acl);
  nv_free_owner(&o);
  return ok;
}

static int nv_open(int dir, const WCHAR *name, int directory, int create,
                   int exclusive, int write, int private_mode, int lock,
                   int remove_access) {
  nv_owner o = {0};
  UNICODE_STRING us;
  OBJECT_ATTRIBUTES oa;
  IO_STATUS_BLOCK io = {0};
  HANDLE h = NULL;
  HANDLE root = dir < 0 ? NULL : (HANDLE)_get_osfhandle(dir);
  size_t n = name ? wcslen(name) : 0;
  if (!n || n > 32766 || root == INVALID_HANDLE_VALUE) {
    errno = EINVAL;
    return -1;
  }
  if ((create || private_mode) && !nv_init_owner(&o)) {
    nv_free_owner(&o);
    errno = EACCES;
    return -1;
  }
  us.Length = (USHORT)(n * sizeof(WCHAR));
  us.MaximumLength = us.Length + sizeof(WCHAR);
  us.Buffer = (PWSTR)name;
  InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, root, create ? &o.sd : NULL);
  ACCESS_MASK access = SYNCHRONIZE | FILE_READ_ATTRIBUTES | READ_CONTROL;
  if (private_mode) access |= WRITE_DAC;
  if (remove_access) access |= DELETE;
  if (directory) access |= FILE_TRAVERSE;
  else if (write) access |= FILE_GENERIC_READ | FILE_GENERIC_WRITE;
  else if (!remove_access) access |= FILE_GENERIC_READ;
  ULONG share = FILE_SHARE_READ | FILE_SHARE_WRITE;
  if (!lock) share |= FILE_SHARE_DELETE;
  ULONG mode = create ? (exclusive ? FILE_CREATE : FILE_OPEN_IF) : FILE_OPEN;
  ULONG options = FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT |
    (directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE);
  NTSTATUS st = NtCreateFile(&h, access, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL,
                             share, mode, options, NULL, 0);
  if (st < 0) {
    nv_free_owner(&o);
    return nv_nt_error(st);
  }
  BY_HANDLE_FILE_INFORMATION info;
  int error = 0;
  if (!GetFileInformationByHandle(h, &info)) error = EIO;
  else if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) error = ELOOP;
  else if (!directory && (write || private_mode) && info.nNumberOfLinks != 1)
    error = EACCES;
  else if (private_mode && !nv_owner_check(h, &o, 1)) error = EACCES;
  nv_free_owner(&o);
  if (error) {
    CloseHandle(h);
    errno = error;
    return -1;
  }
  int fd = _open_osfhandle((intptr_t)h,
    _O_BINARY | _O_NOINHERIT | (write ? _O_RDWR : _O_RDONLY));
  if (fd < 0) CloseHandle(h);
  return fd;
}

static int nv_rename(int fd, int dir, const WCHAR *name) {
  size_t bytes = wcslen(name) * sizeof(WCHAR);
  ULONG size = (ULONG)(sizeof(FILE_RENAME_INFORMATION) + bytes);
  FILE_RENAME_INFORMATION *ri = (FILE_RENAME_INFORMATION *)calloc(1, size);
  if (!ri) { errno = ENOMEM; return -1; }
  ri->ReplaceIfExists = TRUE;
  ri->RootDirectory = (HANDLE)_get_osfhandle(dir);
  ri->FileNameLength = (ULONG)bytes;
  memcpy(ri->FileName, name, bytes);
  IO_STATUS_BLOCK io = {0};
  NTSTATUS st = NtSetInformationFile((HANDLE)_get_osfhandle(fd), &io, ri,
                                    size, FileRenameInformation);
  free(ri);
  return st < 0 ? nv_nt_error(st) : 0;
}

static int nv_unlink(int fd) {
  FILE_DISPOSITION_INFORMATION di = {TRUE};
  IO_STATUS_BLOCK io = {0};
  NTSTATUS st = NtSetInformationFile((HANDLE)_get_osfhandle(fd), &io, &di,
                                    sizeof(di), FileDispositionInformation);
  return st < 0 ? nv_nt_error(st) : 0;
}

static int nv_user_output(const WCHAR *name) {
  return _wopen(name, _O_WRONLY | _O_CREAT | _O_TRUNC | _O_BINARY | _O_NOINHERIT,
                _S_IREAD | _S_IWRITE);
}

static int nv_try_lock(int fd) {
  OVERLAPPED ol = {0};
  if (LockFileEx((HANDLE)_get_osfhandle(fd),
        LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)) return 1;
  return GetLastError() == ERROR_LOCK_VIOLATION ? 0 : -1;
}

static int nv_info(int fd, uint32_t *vol, uint64_t *index, uint64_t *size) {
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle((HANDLE)_get_osfhandle(fd), &info)) return 0;
  *vol = info.dwVolumeSerialNumber;
  *index = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
  *size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
  return 1;
}
""".}

proc nvOpen(dir: cint, name: WideCString, directory, create, exclusive, writable,
            protect, lock, remove: cint): cint {.importc: "nv_open", nodecl.}
proc nvRename(fd, dir: cint, name: WideCString): cint {.importc: "nv_rename", nodecl.}
proc nvUnlink(fd: cint): cint {.importc: "nv_unlink", nodecl.}
proc nvOwned(fd, restrictAcl: cint): cint {.importc: "nv_owned", nodecl.}
proc nvInfo(fd: cint, volume: var uint32, index, length: var uint64): cint
  {.importc: "nv_info", nodecl.}
proc nvUserOutput(name: WideCString): cint {.importc: "nv_user_output", nodecl.}
proc nvLock(fd: cint): cint {.importc: "nv_try_lock", nodecl.}
proc commitFd*(fd: cint): cint {.importc: "_commit", header: "<io.h>", sideEffect.}
proc seek64(fd: cint, off: int64, origin: cint): int64
  {.importc: "_lseeki64", header: "<io.h>".}
proc resize(fd: cint, size: int64): cint {.importc: "_chsize_s", header: "<io.h>".}

proc setErrno(e: cint) =
  {.emit: "errno = `e`;".}

proc invalidName(): cint =
  setErrno(EINVAL)
  -1

proc componentOk(s: string): bool =
  s.len > 0 and s[^1] notin {' ', '.'} and
    s.find({'/', '\\', ':', '\0'}) < 0

proc toNt(path: string): string =
  if path.len == 0 or '\0' in path: return ""
  var n = absolutePath(path).replace('/', '\\')
  if n.startsWith("\\\\?\\"):
    n = n[4 .. ^1]
    if n.startsWith("UNC\\"):
      return "\\??\\UNC\\" & n[4 .. ^1]
    return "\\??\\" & n
  if n.len >= 2 and n[1] == ':':
    return "\\??\\" & n
  if n.startsWith("\\\\"):
    return "\\??\\UNC\\" & n[2 .. ^1]
  ""

proc volumeNt(path: string): string =
  let nt = toNt(path)
  if nt.startsWith("\\??\\UNC\\"):
    let rest = nt[8 .. ^1]
    let s1 = rest.find('\\')
    if s1 < 0: return ""
    let s2 = rest.find('\\', s1 + 1)
    if s2 < 0: return nt
    return nt[0 ..< 8 + s2]
  if nt.len >= 6 and nt[5] == ':':
    # `\??\X:` is the drive. The root directory is `\??\X:\`, and a path
    # that already has the separator must not gain a second one.
    if nt.len >= 7 and nt[6] == '\\':
      return nt[0 .. 6]
    return nt[0 .. 5] & "\\"
  ""

proc leadingVolumeParts*(path: string): int =
  ## Components of `path` that `openVolumeRoot` already opened.
  let n = normalizedPath(path)
  if n.len >= 2 and n[1] == ':':
    return 1
  if n.startsWith("\\\\") or n.startsWith("//"):
    return 2
  0

proc openVolumeRoot*(path: string): cint =
  let name = volumeNt(path)
  if name.len == 0: return invalidName()
  nvOpen(-1, newWideCString(name), 1, 0, 0, 0, 0, 0, 0)

proc openEntry(dirFd: cint, name: string, flags: cint): cint =
  if dirFd < 0 or not componentOk(name): return invalidName()
  let directory = (flags and ODirectory) != 0
  let writable = (flags and (O_WRONLY or O_RDWR)) != 0
  let lock = (flags and lockEntry) != 0
  let protect = (flags and privateDir) != 0 or writable
  let remove = (flags and deleteEntry) != 0 or (writable and not lock)
  nvOpen(dirFd, newWideCString(name), directory.cint, ((flags and O_CREAT) != 0).cint,
         ((flags and O_EXCL) != 0).cint, writable.cint, protect.cint, lock.cint,
         remove.cint)

proc openAt*(dirFd: cint, path: cstring, flags: cint): cint =
  openEntry(dirFd, $path, flags)

proc openAt*(dirFd: cint, path: cstring, flags: cint, mode: Mode): cint =
  openEntry(dirFd, $path, flags)

proc mkdirAt*(dirFd: cint, path: cstring, mode: Mode): cint =
  let fd = openEntry(dirFd, $path, ODirectory or privateDir or O_CREAT or O_EXCL)
  if fd < 0: return -1
  posix.close(fd)

proc walkDirFd*(path: string): cint =
  if path.len == 0 or '\0' in path: return invalidName()
  let norm = normalizedPath(absolutePath(path))
  result = openVolumeRoot(norm)
  if result < 0: return
  var skip = leadingVolumeParts(norm)
  for part in norm.split({'/', '\\'}):
    if part.len == 0: continue
    if skip > 0:
      dec skip
      continue
    let next = openEntry(result, part, ODirectory)
    let why = errno
    discard posix.close(result)
    if next < 0:
      setErrno(why)
      return -1
    result = next

proc openPath(path: string, flags: cint): cint =
  if path.len == 0 or '\0' in path: return invalidName()
  let full = absolutePath(path)
  let parent = walkDirFd(full.parentDir)
  if parent < 0: return -1
  result = openEntry(parent, full.extractFilename, flags)
  let why = errno
  discard posix.close(parent)
  if result < 0: setErrno(why)

proc privateDirFd*(path: string, create, exclusive: bool): cint =
  var flags = ODirectory or privateDir
  if create: flags = flags or O_CREAT
  if exclusive: flags = flags or O_EXCL
  openPath(path, flags)

proc ownedDir*(path: string): bool =
  let fd = walkDirFd(path)
  if fd < 0: return false
  result = nvOwned(fd, 0) == 1
  discard posix.close(fd)

proc ownerOnlyFd*(fd: cint): bool =
  fd >= 0 and nvOwned(fd, 1) == 1

proc resetFile*(fd: cint): bool =
  seek64(fd, 0, 0) == 0 and resize(fd, 0) == 0

proc privateOutput*(path: string): cint =
  ## Truncate only a single-link regular file after checking the handle.
  result = openPath(path, O_CREAT or O_WRONLY)
  if result >= 0 and not resetFile(result):
    discard posix.close(result)
    setErrno(EIO)
    result = -1

proc userOutput*(path: string): cint =
  ## An explicit output path may be a device or a symbolic link.
  if path.len == 0 or '\0' in path: return invalidName()
  nvUserOutput(newWideCString(path))

proc vaultInputFd*(path: string): cint =
  openPath(path, O_RDONLY)

proc openNoFollowWrite*(path: string): cint =
  openPath(path, O_WRONLY)

proc lockParentFd*(path: string): cint =
  openPath(path, ODirectory or privateDir or lockEntry)

proc lockFileFd*(dirFd: cint, name: string): cint =
  ## Deny delete sharing as long as any caller holds this entry.
  openEntry(dirFd, name, lockEntry or O_CREAT or O_RDWR)

proc lockExclusive*(fd: cint): cint =
  ## One for a lock, zero for a busy holder and minus one for an I/O error.
  nvLock(fd)

proc fileIdentity*(fd: cint): tuple[volume: uint32, index, size: uint64] =
  if fd < 0 or nvInfo(fd, result.volume, result.index, result.size) != 1:
    raiseOSError(osLastError())

proc sameOpenFile*(a, b: cint): bool =
  try:
    let x = fileIdentity(a)
    let y = fileIdentity(b)
    x.volume == y.volume and x.index == y.index
  except OSError:
    false

proc heldName*(dirFd, fd: cint, name: cstring): bool =
  let other = openAt(dirFd, name, ONoFollow)
  if other < 0: return false
  result = sameOpenFile(fd, other)
  discard posix.close(other)

proc renameHeld*(fd, dirFd: cint, name: string): cint =
  if not componentOk(name): return invalidName()
  nvRename(fd, dirFd, newWideCString(name))

proc unlinkAt*(dirFd: cint, path: cstring, flags: cint): cint =
  let fd = openEntry(dirFd, $path, deleteEntry)
  if fd < 0: return -1
  result = nvUnlink(fd)
  discard posix.close(fd)

proc replacePath*(src, dest: string): cint =
  ## Hold both the source file and destination directory until the rename.
  if dest.len == 0 or '\0' in dest: return invalidName()
  let parent = walkDirFd(absolutePath(dest).parentDir)
  if parent < 0: return -1
  let fd = openPath(src, deleteEntry)
  result = if fd < 0: -1.cint else: renameHeld(fd, parent, dest.extractFilename)
  let why = errno
  if fd >= 0: discard posix.close(fd)
  discard posix.close(parent)
  if result < 0: setErrno(why)

proc overwriteFd*(fd: cint) =
  if fd < 0: return
  var size: uint64
  var vol: uint32
  var index: uint64
  if nvInfo(fd, vol, index, size) == 0 or seek64(fd, 0, 0) < 0: return
  var buf: array[8192, byte]
  while size > 0:
    let n = min(size, buf.len.uint64).int
    if not urandom(buf):
      burnBytes(addr buf[0], buf.len)
    if writeAll(fd, addr buf[0], n) != 0: break
    size -= n.uint64
  discard commitFd(fd)

proc shredRegular*(path: string) =
  if path.len == 0 or '\0' in path: return
  let fd = openNoFollowWrite(path)
  if fd >= 0:
    overwriteFd(fd)
    discard nvUnlink(fd)
    discard posix.close(fd)
  elif symlinkExists(path):
    try: removeFile(path) except CatchableError: discard
