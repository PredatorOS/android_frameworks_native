/*
 * Copyright (C) 2026 The PredatorOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#include "AppDataBackup.h"

#include <android-base/logging.h>
#include <android-base/unique_fd.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <private/android_filesystem_config.h>
#include <selinux/android.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "utils.h"

namespace android {
namespace installd {

namespace {

constexpr std::array<uint8_t, 4> kMagic = {'P', 'B', 'A', 'K'};
constexpr uint32_t kFormatVersion = 1;

constexpr uint8_t kEntryEof = 0;
constexpr uint8_t kEntryDir = 1;
constexpr uint8_t kEntryFile = 2;
constexpr uint8_t kEntrySymlink = 3;

constexpr uint8_t kRootCe = 1;
constexpr uint8_t kRootDe = 2;
constexpr uint8_t kRootExtData = 3;
constexpr uint8_t kRootExtObb = 4;

constexpr size_t kIoBufferSize = 64 * 1024;
constexpr uint32_t kMaxPathLen = 4096;
constexpr uint64_t kMaxFileSize = 16ULL * 1024ULL * 1024ULL * 1024ULL;

binder::Status makeError(const std::string& msg) {
    LOG(ERROR) << "AppDataBackup: " << msg;
    return binder::Status::fromServiceSpecificError(1, msg.c_str());
}

bool writeAll(int fd, const void* buf, size_t len) {
    const auto* ptr = static_cast<const uint8_t*>(buf);
    size_t remaining = len;
    while (remaining > 0) {
        const ssize_t written = TEMP_FAILURE_RETRY(write(fd, ptr, remaining));
        if (written <= 0) {
            return false;
        }
        ptr += static_cast<size_t>(written);
        remaining -= static_cast<size_t>(written);
    }
    return true;
}

bool readAll(int fd, void* buf, size_t len) {
    auto* ptr = static_cast<uint8_t*>(buf);
    size_t remaining = len;
    while (remaining > 0) {
        const ssize_t n = TEMP_FAILURE_RETRY(read(fd, ptr, remaining));
        if (n <= 0) {
            return false;
        }
        ptr += static_cast<size_t>(n);
        remaining -= static_cast<size_t>(n);
    }
    return true;
}

bool writeU8(int fd, uint8_t v) {
    return writeAll(fd, &v, sizeof(v));
}

bool writeU32(int fd, uint32_t v) {
    uint8_t b[4] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8) & 0xFFu),
            static_cast<uint8_t>((v >> 16) & 0xFFu),
            static_cast<uint8_t>((v >> 24) & 0xFFu),
    };
    return writeAll(fd, b, sizeof(b));
}

bool writeU64(int fd, uint64_t v) {
    uint8_t b[8] = {
            static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8) & 0xFFu),
            static_cast<uint8_t>((v >> 16) & 0xFFu),
            static_cast<uint8_t>((v >> 24) & 0xFFu),
            static_cast<uint8_t>((v >> 32) & 0xFFu),
            static_cast<uint8_t>((v >> 40) & 0xFFu),
            static_cast<uint8_t>((v >> 48) & 0xFFu),
            static_cast<uint8_t>((v >> 56) & 0xFFu),
    };
    return writeAll(fd, b, sizeof(b));
}

bool readU8(int fd, uint8_t* out) {
    return readAll(fd, out, sizeof(*out));
}

bool readU32(int fd, uint32_t* out) {
    uint8_t b[4] = {};
    if (!readAll(fd, b, sizeof(b))) {
        return false;
    }
    *out = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
           (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
    return true;
}

bool readU64(int fd, uint64_t* out) {
    uint8_t b[8] = {};
    if (!readAll(fd, b, sizeof(b))) {
        return false;
    }
    *out = static_cast<uint64_t>(b[0]) | (static_cast<uint64_t>(b[1]) << 8) |
           (static_cast<uint64_t>(b[2]) << 16) | (static_cast<uint64_t>(b[3]) << 24) |
           (static_cast<uint64_t>(b[4]) << 32) | (static_cast<uint64_t>(b[5]) << 40) |
           (static_cast<uint64_t>(b[6]) << 48) | (static_cast<uint64_t>(b[7]) << 56);
    return true;
}

bool isSafeRelativePath(const std::string& rel) {
    if (rel.empty() || rel.size() > kMaxPathLen) {
        return false;
    }
    if (rel.front() == '/' || rel.back() == '/') {
        return false;
    }
    size_t start = 0;
    while (start < rel.size()) {
        const size_t slash = rel.find('/', start);
        const size_t end = (slash == std::string::npos) ? rel.size() : slash;
        const size_t segLen = end - start;
        if (segLen == 0) {
            return false;
        }
        const std::string seg = rel.substr(start, segLen);
        if (seg == "." || seg == "..") {
            return false;
        }
        if (seg.find('\0') != std::string::npos) {
            return false;
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return true;
}

bool shouldSkipTopLevel(uint8_t rootId, const std::string& name) {
    if (name == "cache" || name == "code_cache") {
        return true;
    }
    if ((rootId == kRootCe || rootId == kRootDe) && name == "lib") {
        return true;
    }
    return false;
}

bool writeEntryHeader(int outFd, uint8_t type, uint8_t rootId, uint32_t mode, int64_t mtimeSec,
                      const std::string& relPath, uint64_t dataLen) {
    if (!writeU8(outFd, type) || !writeU8(outFd, rootId) || !writeU32(outFd, mode) ||
        !writeU64(outFd, static_cast<uint64_t>(mtimeSec)) ||
        !writeU32(outFd, static_cast<uint32_t>(relPath.size())) ||
        !writeAll(outFd, relPath.data(), relPath.size()) || !writeU64(outFd, dataLen)) {
        return false;
    }
    return true;
}

bool streamDirectoryTree(int outFd, uint8_t rootId, const std::string& baseDir,
                         const std::string& relDir, std::vector<uint8_t>& ioBuf) {
    const std::string fullDir = relDir.empty() ? baseDir : (baseDir + "/" + relDir);
    std::unique_ptr<DIR, int (*)(DIR*)> dir(opendir(fullDir.c_str()), closedir);
    if (!dir) {
        if (errno == ENOENT) {
            return true;
        }
        PLOG(WARNING) << "AppDataBackup: opendir failed for " << fullDir;
        return true;
    }

    std::vector<std::string> names;
    while (struct dirent* ent = readdir(dir.get())) {
        const std::string name(ent->d_name);
        if (name == "." || name == "..") {
            continue;
        }
        if (relDir.empty() && shouldSkipTopLevel(rootId, name)) {
            continue;
        }
        names.push_back(name);
    }
    dir.reset();
    std::sort(names.begin(), names.end());

    for (const std::string& name : names) {
        const std::string relPath = relDir.empty() ? name : (relDir + "/" + name);
        if (relPath.size() > kMaxPathLen) {
            continue;
        }
        const std::string fullPath = baseDir + "/" + relPath;
        struct stat st = {};
        if (lstat(fullPath.c_str(), &st) != 0) {
            continue;
        }
        const uint32_t mode = static_cast<uint32_t>(st.st_mode & 07777u);
        const int64_t mtimeSec = static_cast<int64_t>(st.st_mtim.tv_sec);

        if (S_ISDIR(st.st_mode)) {
            if (!writeEntryHeader(outFd, kEntryDir, rootId, mode, mtimeSec, relPath, 0)) {
                return false;
            }
            if (!streamDirectoryTree(outFd, rootId, baseDir, relPath, ioBuf)) {
                return false;
            }
        } else if (S_ISREG(st.st_mode)) {
            android::base::unique_fd fileFd(
                    TEMP_FAILURE_RETRY(open(fullPath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC)));
            if (fileFd.get() < 0) {
                continue;
            }
            struct stat fst = {};
            if (fstat(fileFd.get(), &fst) != 0 || !S_ISREG(fst.st_mode)) {
                continue;
            }
            const uint64_t fileSize = fst.st_size > 0 ? static_cast<uint64_t>(fst.st_size) : 0ULL;
            if (fileSize > kMaxFileSize) {
                continue;
            }
            if (!writeEntryHeader(outFd, kEntryFile, rootId, mode, mtimeSec, relPath, fileSize)) {
                return false;
            }
            uint64_t remaining = fileSize;
            while (remaining > 0) {
                const size_t chunk =
                        static_cast<size_t>(std::min<uint64_t>(remaining, ioBuf.size()));
                const ssize_t n = TEMP_FAILURE_RETRY(read(fileFd.get(), ioBuf.data(), chunk));
                if (n < 0) {
                    return false;
                }
                if (n == 0) {
                    // File shrank concurrently; pad with zeros to preserve archive framing.
                    std::fill(ioBuf.begin(), ioBuf.begin() + static_cast<ptrdiff_t>(chunk), 0u);
                    if (!writeAll(outFd, ioBuf.data(), chunk)) {
                        return false;
                    }
                    remaining -= chunk;
                } else {
                    if (!writeAll(outFd, ioBuf.data(), static_cast<size_t>(n))) {
                        return false;
                    }
                    remaining -= static_cast<uint64_t>(n);
                }
            }
        } else if (S_ISLNK(st.st_mode)) {
            std::vector<char> targetBuf(kMaxPathLen + 1, '\0');
            const ssize_t linkLen =
                    readlink(fullPath.c_str(), targetBuf.data(), targetBuf.size() - 1);
            if (linkLen <= 0) {
                continue;
            }
            const auto ulen = static_cast<uint64_t>(linkLen);
            if (!writeEntryHeader(outFd, kEntrySymlink, rootId, mode, mtimeSec, relPath, ulen)) {
                return false;
            }
            if (!writeAll(outFd, targetBuf.data(), static_cast<size_t>(linkLen))) {
                return false;
            }
        }
    }
    return true;
}

int excludeLibAndCacheOnClear(const char* name, const int /*is_dir*/) {
    if (name == nullptr) {
        return 0;
    }
    return (strcmp(name, "lib") == 0) ? 1 : 0;
}

bool ensureParentDirs(const std::string& baseDir, const std::string& relPath, uid_t uid, gid_t gid,
                      mode_t dirMode) {
    size_t pos = 0;
    while ((pos = relPath.find('/', pos)) != std::string::npos) {
        const std::string sub = baseDir + "/" + relPath.substr(0, pos);
        if (mkdir(sub.c_str(), dirMode) == 0) {
            (void)lchown(sub.c_str(), uid, gid);
        } else if (errno != EEXIST) {
            return false;
        }
        pos++;
    }
    return true;
}

bool skipBytes(int fd, uint64_t len, std::vector<uint8_t>& ioBuf) {
    uint64_t remaining = len;
    while (remaining > 0) {
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(remaining, ioBuf.size()));
        if (!readAll(fd, ioBuf.data(), chunk)) {
            return false;
        }
        remaining -= chunk;
    }
    return true;
}

struct DirFixup {
    std::string path;
    mode_t mode;
    int64_t mtimeSec;
};

void applyMtime(const std::string& path, int64_t mtimeSec) {
    struct timespec ts[2] = {};
    ts[0].tv_sec = static_cast<time_t>(mtimeSec);
    ts[0].tv_nsec = 0;
    ts[1].tv_sec = static_cast<time_t>(mtimeSec);
    ts[1].tv_nsec = 0;
    (void)utimensat(AT_FDCWD, path.c_str(), ts, AT_SYMLINK_NOFOLLOW);
}

}  // namespace

binder::Status backup_app_data_stream(const std::optional<std::string>& uuid,
                                      const std::string& package_name, userid_t user_id,
                                      int32_t flags, int out_fd) {
    if (out_fd < 0) {
        return makeError("Invalid output file descriptor");
    }

    if (!writeAll(out_fd, kMagic.data(), kMagic.size()) || !writeU32(out_fd, kFormatVersion)) {
        return makeError("Failed to write backup header");
    }

    const char* uuidPtr = uuid ? uuid->c_str() : nullptr;
    const char* pkgPtr = package_name.c_str();
    std::vector<uint8_t> ioBuf(kIoBufferSize);

    if ((flags & kFlagBackupCe) != 0) {
        const std::string cePath = create_data_user_ce_package_path(uuidPtr, user_id, pkgPtr);
        if (!streamDirectoryTree(out_fd, kRootCe, cePath, "", ioBuf)) {
            return makeError("Failed streaming CE app data");
        }
    }
    if ((flags & kFlagBackupDe) != 0) {
        const std::string dePath = create_data_user_de_package_path(uuidPtr, user_id, pkgPtr);
        if (!streamDirectoryTree(out_fd, kRootDe, dePath, "", ioBuf)) {
            return makeError("Failed streaming DE app data");
        }
    }
    if ((flags & kFlagBackupExtData) != 0) {
        const std::string extDataPath =
                create_data_media_package_path(uuidPtr, user_id, "data", pkgPtr);
        if (!streamDirectoryTree(out_fd, kRootExtData, extDataPath, "", ioBuf)) {
            return makeError("Failed streaming external data");
        }
    }
    if ((flags & kFlagBackupExtObb) != 0) {
        const std::string extObbPath =
                create_data_media_package_path(uuidPtr, user_id, "obb", pkgPtr);
        if (!streamDirectoryTree(out_fd, kRootExtObb, extObbPath, "", ioBuf)) {
            return makeError("Failed streaming OBB data");
        }
    }

    if (!writeU8(out_fd, kEntryEof)) {
        return makeError("Failed to write backup EOF marker");
    }

    return binder::Status::ok();
}

binder::Status restore_app_data_stream(const std::optional<std::string>& uuid,
                                       const std::string& package_name, userid_t user_id,
                                       appid_t app_id, const std::string& se_info, int32_t flags,
                                       int in_fd) {
    if (in_fd < 0) {
        return makeError("Invalid input file descriptor");
    }

    std::array<uint8_t, 4> magic = {};
    uint32_t version = 0;
    if (!readAll(in_fd, magic.data(), magic.size()) || !readU32(in_fd, &version)) {
        return makeError("Failed to read backup header");
    }
    if (magic != kMagic || version != kFormatVersion) {
        return makeError("Unsupported backup stream magic or version");
    }

    const char* uuidPtr = uuid ? uuid->c_str() : nullptr;
    const char* pkgPtr = package_name.c_str();
    const uid_t appUid = multiuser_get_uid(user_id, app_id);
    const gid_t mediaRwGid = multiuser_get_uid(user_id, AID_MEDIA_RW);
    const std::string mediaBase = create_data_media_path(uuidPtr, user_id);
    auto resolveParentGid = [mediaRwGid](const std::string& dir) -> gid_t {
        struct stat st = {};
        if (stat(dir.c_str(), &st) == 0) {
            return st.st_gid;
        }
        return mediaRwGid;
    };
    const gid_t extDataGid = resolveParentGid(mediaBase + "/Android/data");
    const gid_t extObbGid = resolveParentGid(mediaBase + "/Android/obb");

    const std::string cePath = create_data_user_ce_package_path(uuidPtr, user_id, pkgPtr);
    const std::string dePath = create_data_user_de_package_path(uuidPtr, user_id, pkgPtr);
    const std::string extDataPath =
            create_data_media_package_path(uuidPtr, user_id, "data", pkgPtr);
    const std::string extObbPath =
            create_data_media_package_path(uuidPtr, user_id, "obb", pkgPtr);

    if ((flags & kFlagBackupCe) != 0) {
        delete_dir_contents(cePath.c_str(), 0, excludeLibAndCacheOnClear, true);
    }
    if ((flags & kFlagBackupDe) != 0) {
        delete_dir_contents(dePath.c_str(), 0, excludeLibAndCacheOnClear, true);
    }
    if ((flags & kFlagBackupExtData) != 0) {
        delete_dir_contents(extDataPath, true);
    }
    if ((flags & kFlagBackupExtObb) != 0) {
        delete_dir_contents(extObbPath, true);
    }

    bool touchedCe = false;
    bool touchedDe = false;
    bool touchedExtData = false;
    bool touchedExtObb = false;

    std::vector<DirFixup> dirFixups;
    std::vector<uint8_t> ioBuf(kIoBufferSize);

    while (true) {
        uint8_t entryType = 0;
        if (!readU8(in_fd, &entryType)) {
            return makeError("Unexpected EOF reading entry type");
        }
        if (entryType == kEntryEof) {
            break;
        }

        uint8_t rootId = 0;
        uint32_t mode = 0;
        uint64_t mtimeRaw = 0;
        uint32_t pathLen = 0;
        if (!readU8(in_fd, &rootId) || !readU32(in_fd, &mode) || !readU64(in_fd, &mtimeRaw) ||
            !readU32(in_fd, &pathLen)) {
            return makeError("Corrupt entry header");
        }
        if (pathLen == 0 || pathLen > kMaxPathLen) {
            return makeError("Invalid entry path length");
        }
        std::string relPath(pathLen, '\0');
        if (!readAll(in_fd, relPath.data(), pathLen)) {
            return makeError("Failed reading entry path");
        }
        uint64_t dataLen = 0;
        if (!readU64(in_fd, &dataLen)) {
            return makeError("Failed reading entry data length");
        }
        if (dataLen > kMaxFileSize) {
            return makeError("Entry data exceeds maximum supported size");
        }
        if (!isSafeRelativePath(relPath)) {
            return makeError("Unsafe relative path in archive: " + relPath);
        }

        const std::string* baseDir = nullptr;
        uid_t ownerUid = appUid;
        gid_t ownerGid = appUid;
        bool isExt = false;
        bool enabled = false;

        switch (rootId) {
            case kRootCe:
                baseDir = &cePath;
                enabled = (flags & kFlagBackupCe) != 0;
                break;
            case kRootDe:
                baseDir = &dePath;
                enabled = (flags & kFlagBackupDe) != 0;
                break;
            case kRootExtData:
                baseDir = &extDataPath;
                ownerUid = appUid;
                ownerGid = extDataGid;
                isExt = true;
                enabled = (flags & kFlagBackupExtData) != 0;
                break;
            case kRootExtObb:
                baseDir = &extObbPath;
                ownerUid = appUid;
                ownerGid = extObbGid;
                isExt = true;
                enabled = (flags & kFlagBackupExtObb) != 0;
                break;
            default:
                return makeError("Unknown root id in archive");
        }

        if (!enabled) {
            if (!skipBytes(in_fd, dataLen, ioBuf)) {
                return makeError("Failed skipping disabled root entry");
            }
            continue;
        }

        if (rootId == kRootCe) {
            touchedCe = true;
        } else if (rootId == kRootDe) {
            touchedDe = true;
        } else if (rootId == kRootExtData) {
            if (!touchedExtData) {
                (void)create_dir_if_needed(extDataPath, 0770);
                (void)lchown(extDataPath.c_str(), ownerUid, ownerGid);
                touchedExtData = true;
            }
        } else if (rootId == kRootExtObb) {
            if (!touchedExtObb) {
                (void)create_dir_if_needed(extObbPath, 0770);
                (void)lchown(extObbPath.c_str(), ownerUid, ownerGid);
                touchedExtObb = true;
            }
        }

        if (!ensureParentDirs(*baseDir, relPath, ownerUid, ownerGid, isExt ? 0770 : 0700)) {
            return makeError("Failed creating parent directories for " + relPath);
        }

        const std::string fullPath = *baseDir + "/" + relPath;
        const auto mtimeSec = static_cast<int64_t>(mtimeRaw);

        if (entryType == kEntryDir) {
            if (dataLen != 0 && !skipBytes(in_fd, dataLen, ioBuf)) {
                return makeError("Failed skipping directory payload");
            }
            if (mkdir(fullPath.c_str(), 0700) != 0 && errno != EEXIST) {
                return makeError("Failed mkdir for " + fullPath);
            }
            (void)lchown(fullPath.c_str(), ownerUid, ownerGid);
            const mode_t finalMode = isExt ? 0770 : static_cast<mode_t>(mode & 0777u);
            dirFixups.push_back(DirFixup{fullPath, finalMode, mtimeSec});
        } else if (entryType == kEntryFile) {
            (void)unlink(fullPath.c_str());
            android::base::unique_fd outFd(TEMP_FAILURE_RETRY(
                    open(fullPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                         isExt ? 0660 : 0600)));
            if (outFd.get() < 0) {
                return makeError("Failed creating file " + fullPath);
            }
            uint64_t remaining = dataLen;
            while (remaining > 0) {
                const size_t chunk =
                        static_cast<size_t>(std::min<uint64_t>(remaining, ioBuf.size()));
                if (!readAll(in_fd, ioBuf.data(), chunk)) {
                    return makeError("Truncated file data for " + relPath);
                }
                if (!writeAll(outFd.get(), ioBuf.data(), chunk)) {
                    return makeError("Write failed for " + fullPath);
                }
                remaining -= chunk;
            }
            (void)fchown(outFd.get(), ownerUid, ownerGid);
            const mode_t finalMode = isExt ? 0660 : static_cast<mode_t>(mode & 0777u);
            (void)fchmod(outFd.get(), finalMode);
            outFd.reset();
            applyMtime(fullPath, mtimeSec);
        } else if (entryType == kEntrySymlink) {
            if (dataLen == 0 || dataLen > kMaxPathLen) {
                return makeError("Invalid symlink target length");
            }
            std::string target(static_cast<size_t>(dataLen), '\0');
            if (!readAll(in_fd, target.data(), static_cast<size_t>(dataLen))) {
                return makeError("Failed reading symlink target");
            }
            if (!isExt) {
                (void)unlink(fullPath.c_str());
                if (symlink(target.c_str(), fullPath.c_str()) == 0) {
                    (void)lchown(fullPath.c_str(), ownerUid, ownerGid);
                }
            }
        } else {
            return makeError("Unknown entry type in archive");
        }
    }

    for (auto it = dirFixups.rbegin(); it != dirFixups.rend(); ++it) {
        (void)chmod(it->path.c_str(), it->mode);
        applyMtime(it->path, it->mtimeSec);
    }

    const unsigned int seflags = SELINUX_ANDROID_RESTORECON_RECURSE;
    if (touchedCe) {
        if (selinux_android_restorecon_pkgdir(cePath.c_str(), se_info.c_str(), appUid, seflags) <
            0) {
            return makeError("restorecon failed for CE data: " + cePath);
        }
    }
    if (touchedDe) {
        if (selinux_android_restorecon_pkgdir(dePath.c_str(), se_info.c_str(), appUid, seflags) <
            0) {
            return makeError("restorecon failed for DE data: " + dePath);
        }
    }
    if (touchedExtData) {
        (void)selinux_android_restorecon(extDataPath.c_str(), seflags);
    }
    if (touchedExtObb) {
        (void)selinux_android_restorecon(extObbPath.c_str(), seflags);
    }

    return binder::Status::ok();
}

}  // namespace installd
}  // namespace android
