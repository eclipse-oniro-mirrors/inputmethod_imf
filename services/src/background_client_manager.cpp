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

#include "background_client_manager.h"

namespace OHOS {
namespace MiscServices {

BackgroundClientManager &BackgroundClientManager::GetInstance()
{
    static BackgroundClientManager instance;
    return instance;
}

int32_t BackgroundClientManager::AddClient(const BackgroundClientInfo &info)
{
    auto clientInfo = std::make_shared<BackgroundClientInfo>(info);
    int32_t ret = AddDeathRecipient(clientInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to add death recipient, ret: %{public}d", ret);
        return ret;
    }
    std::lock_guard<std::mutex> lock(clientsLock_);
    auto &userClients = clients_[clientInfo->userId];
    auto it = userClients.find(clientInfo->pid);
    if (it != userClients.end()) {
        RemoveDeathRecipient(it->second);
        userClients.erase(it);
    }
    userClients[clientInfo->pid] = clientInfo;
    IMSA_HILOGI("add background client, userId: %{public}d, pid: %{public}d, windowId: %{public}u", clientInfo->userId,
        clientInfo->pid, clientInfo->windowId);
    return ErrorCode::NO_ERROR;
}

int32_t BackgroundClientManager::RemoveClient(pid_t pid)
{
    std::lock_guard<std::mutex> lock(clientsLock_);
    for (auto &userEntry : clients_) {
        auto it = userEntry.second.find(pid);
        if (it != userEntry.second.end()) {
            RemoveDeathRecipient(it->second);
            userEntry.second.erase(it);
            if (userEntry.second.empty()) {
                clients_.erase(userEntry.first);
            }
            IMSA_HILOGI("remove background client, pid: %{public}d", pid);
            return ErrorCode::NO_ERROR;
        }
    }
    IMSA_HILOGD("background client not found, pid: %{public}d", pid);
    return ErrorCode::NO_ERROR;
}

std::shared_ptr<BackgroundClientInfo> BackgroundClientManager::GetClient(int32_t userId, pid_t pid)
{
    std::lock_guard<std::mutex> lock(clientsLock_);
    auto userIt = clients_.find(userId);
    if (userIt == clients_.end()) {
        return nullptr;
    }
    auto it = userIt->second.find(pid);
    if (it == userIt->second.end()) {
        return nullptr;
    }
    return it->second;
}

std::shared_ptr<BackgroundClientInfo> BackgroundClientManager::GetClientByWindowId(int32_t userId, uint32_t windowId)
{
    std::lock_guard<std::mutex> lock(clientsLock_);
    auto userIt = clients_.find(userId);
    if (userIt == clients_.end()) {
        return nullptr;
    }
    for (auto &item : userIt->second) {
        if (item.second != nullptr && item.second->windowId == windowId) {
            return item.second;
        }
    }
    return nullptr;
}

void BackgroundClientManager::Clear()
{
    std::lock_guard<std::mutex> lock(clientsLock_);
    for (auto &userEntry : clients_) {
        for (auto &item : userEntry.second) {
            RemoveDeathRecipient(item.second);
        }
    }
    clients_.clear();
}

int32_t BackgroundClientManager::AddDeathRecipient(const std::shared_ptr<BackgroundClientInfo> &info)
{
    if (info == nullptr || info->client == nullptr) {
        IMSA_HILOGE("client is nullptr!");
        return ErrorCode::ERROR_CLIENT_NULL_POINTER;
    }
    info->deathRecipient = new (std::nothrow) InputDeathRecipient();
    if (info->deathRecipient == nullptr) {
        IMSA_HILOGE("failed to new deathRecipient!");
        return ErrorCode::ERROR_IMSA_MALLOC_FAILED;
    }
    info->deathRecipient->SetDeathRecipient(
        [this, pid = info->pid, client = info->client](const wptr<IRemoteObject> &) { OnClientDied(pid, client); });
    if (info->client->AsObject()->IsProxyObject() &&
        !info->client->AsObject()->AddDeathRecipient(info->deathRecipient)) {
        IMSA_HILOGE("failed to add client death recipient!");
        return ErrorCode::ERROR_ADD_DEATH_RECIPIENT_FAILED;
    }
    return ErrorCode::NO_ERROR;
}

void BackgroundClientManager::RemoveDeathRecipient(const std::shared_ptr<BackgroundClientInfo> &info)
{
    if (info == nullptr || info->deathRecipient == nullptr || info->client == nullptr) {
        return;
    }
    info->client->AsObject()->RemoveDeathRecipient(info->deathRecipient);
}

void BackgroundClientManager::OnClientDied(pid_t pid, const sptr<IInputClient> &remote)
{
    if (remote == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(clientsLock_);
    for (auto &userEntry : clients_) {
        auto it = userEntry.second.find(pid);
        if (it != userEntry.second.end() && it->second != nullptr && it->second->client == remote) {
            IMSA_HILOGI("background client died, userId: %{public}d, pid: %{public}d", userEntry.first, pid);
            RemoveDeathRecipient(it->second);
            userEntry.second.erase(it);
            if (userEntry.second.empty()) {
                clients_.erase(userEntry.first);
            }
            return;
        }
    }
}
} // namespace MiscServices
} // namespace OHOS
