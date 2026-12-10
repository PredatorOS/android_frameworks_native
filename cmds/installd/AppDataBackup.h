/*
 * Copyright (C) 2026 The PredatorOS Project
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ANDROID_INSTALLD_APP_DATA_BACKUP_H_
#define ANDROID_INSTALLD_APP_DATA_BACKUP_H_

#include <binder/Status.h>
#include <cutils/multiuser.h>

#include <cstdint>
#include <optional>
#include <string>

namespace android {
namespace installd {

constexpr int32_t kFlagBackupCe = 1 << 0;
constexpr int32_t kFlagBackupDe = 1 << 1;
constexpr int32_t kFlagBackupExtData = 1 << 2;
constexpr int32_t kFlagBackupExtObb = 1 << 3;

binder::Status backup_app_data_stream(const std::optional<std::string>& uuid,
                                      const std::string& package_name, userid_t user_id,
                                      int32_t flags, int out_fd);

binder::Status restore_app_data_stream(const std::optional<std::string>& uuid,
                                       const std::string& package_name, userid_t user_id,
                                       appid_t app_id, const std::string& se_info, int32_t flags,
                                       int in_fd);

}  // namespace installd
}  // namespace android

#endif  // ANDROID_INSTALLD_APP_DATA_BACKUP_H_
