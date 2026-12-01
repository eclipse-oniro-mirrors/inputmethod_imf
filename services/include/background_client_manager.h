/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef SERVICES_INCLUDE_BACKGROUND_CLIENT_MANAGER_H
#define SERVICES_INCLUDE_BACKGROUND_CLIENT_MANAGER_H

#include <map>
#include <memory>
#include <mutex>

#include "global.h"
#include "iinput_client.h"
#include "input_death_recipient.h"
#include "iremote_object.h"

namespace OHOS {
namespace MiscServices {
struct BackgroundClientInfo {
    uint32_t windowId{ 0 };
    pid_t pid{ 0 };
    int32_t userId{ 0 };
    sptr<IInputClient> client{ nullptr };
    sptr<InputDeathRecipient> deathRecipient{ nullptr };
};

class BackgroundClientManager {
public:
    static BackgroundClientManager &GetInstance();
    int32_t AddClient(const BackgroundClientInfo &info);
    int32_t RemoveClient(pid_t pid);
    std::shared_ptr<BackgroundClientInfo> GetClient(int32_t userId, pid_t pid);
    std::shared_ptr<BackgroundClientInfo> GetClientByWindowId(int32_t userId, uint32_t windowId);
    void Clear();

private:
    BackgroundClientManager() = default;
    ~BackgroundClientManager() = default;
    BackgroundClientManager(const BackgroundClientManager &) = delete;
    BackgroundClientManager &operator=(const BackgroundClientManager &) = delete;
    void OnClientDied(pid_t pid, const sptr<IInputClient> &remote);
    int32_t AddDeathRecipient(const std::shared_ptr<BackgroundClientInfo> &info);
    void RemoveDeathRecipient(const std::shared_ptr<BackgroundClientInfo> &info);
    std::mutex clientsLock_;
    std::map<int32_t, std::map<pid_t, std::shared_ptr<BackgroundClientInfo>>> clients_;
};
} // namespace MiscServices
} // namespace OHOS
#endif // SERVICES_INCLUDE_BACKGROUND_CLIENT_MANAGER_H
