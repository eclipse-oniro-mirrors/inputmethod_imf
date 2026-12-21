/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "client_group.h"

#include <cinttypes>

#include "event_status_manager.h"
#include "identity_checker_impl.h"
#include "variant_util.h"

namespace OHOS {
namespace MiscServices {
// LCOV_EXCL_START
uint64_t ClientGroup::GetDisplayGroupId()
{
    return displayGroupId_;
}

int32_t ClientGroup::AddClientInfo(
    const sptr<IRemoteObject> &inputClient, const InputClientInfo &clientInfo)
{
    auto cacheInfo = GetClientInfo(inputClient);
    if (cacheInfo != nullptr) {
        IMSA_HILOGD("info is existed.");
        UpdateClientInfo(inputClient,
            { { UpdateFlag::TEXT_CONFIG, clientInfo.config }, { UpdateFlag::CLIENT_TYPE, clientInfo.type },
                { UpdateFlag::UIEXTENSION_TOKENID, clientInfo.uiExtensionTokenId },
                { UpdateFlag::UIEXTENSION_HOST_WINDOW_PID, clientInfo.uiExtensionHostPid },
                { UpdateFlag::CLIENT_GROUP_ID, clientInfo.clientGroupId } });
        return ErrorCode::NO_ERROR;
    }
    auto info = std::make_shared<InputClientInfo>(clientInfo);
    std::weak_ptr<InputClientInfo> weakClientInfo = info;
    info->deathRecipient->SetDeathRecipient([this, weakClientInfo](const wptr<IRemoteObject> &) {
        auto clientInfo = weakClientInfo.lock();
        if (clientInfo == nullptr) {
            IMSA_HILOGD("clientInfo is nullptr.");
            return;
        }
        this->OnClientDied(clientInfo->client);
    });
    auto obj = info->client->AsObject();
    if (obj == nullptr) {
        IMSA_HILOGE("client obj is nullptr!");
        return ErrorCode::ERROR_CLIENT_NULL_POINTER;
    }
    if (obj->IsProxyObject() && !obj->AddDeathRecipient(info->deathRecipient)) {
        IMSA_HILOGE("failed to add client death recipient!");
        return ErrorCode::ERROR_CLIENT_ADD_FAILED;
    }
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    mapClients_.insert({ inputClient, info });
    IMSA_HILOGI(
        "add client with pid: %{public}d displayGroupId: %{public}" PRIu64 " end.", clientInfo.pid, displayGroupId_);
    return ErrorCode::NO_ERROR;
}
// LCOV_EXCL_STOP
bool ClientGroup::IsEmpty()
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    return mapClients_.empty();
}

void ClientGroup::RemoveClientInfo(const sptr<IRemoteObject> &client)
{
    auto clientInfo = GetClientInfo(client);
    if (clientInfo == nullptr) {
        IMSA_HILOGD("client already removed.");
        return;
    }
    if (clientInfo->deathRecipient != nullptr) {
        IMSA_HILOGD("deathRecipient remove.");
        client->RemoveDeathRecipient(clientInfo->deathRecipient);
    }
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    mapClients_.erase(client);
    IMSA_HILOGI("client[%{public}d] is removed.", clientInfo->pid);
}
// LCOV_EXCL_START
void ClientGroup::UpdateClientInfo(const sptr<IRemoteObject> &client,
    const std::unordered_map<UpdateFlag, std::variant<bool, uint32_t, ImeType, ClientState, TextTotalConfig, ClientType,
                                             pid_t, std::shared_ptr<BindImeData>, uint64_t, RequestKeyboardReason>>
        &updateInfos)
{
    if (client == nullptr) {
        IMSA_HILOGE("client is nullptr!");
        return;
    }
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto it = mapClients_.find(client);
    if (it == mapClients_.end() || it->second == nullptr) {
        IMSA_HILOGD("client not found.");
        return;
    }
    for (const auto &updateInfo : updateInfos) {
        switch (updateInfo.first) {
            case UpdateFlag::ISSHOWKEYBOARD: {
                VariantUtil::GetValue(updateInfo.second, it->second->isShowKeyboard);
                break;
            }
            case UpdateFlag::STATE: {
                VariantUtil::GetValue(updateInfo.second, it->second->state);
                break;
            }
            case UpdateFlag::TEXT_CONFIG: {
                VariantUtil::GetValue(updateInfo.second, it->second->config);
                break;
            }
            case UpdateFlag::UIEXTENSION_TOKENID: {
                VariantUtil::GetValue(updateInfo.second, it->second->uiExtensionTokenId);
                break;
            }
            case UpdateFlag::CLIENT_TYPE: {
                VariantUtil::GetValue(updateInfo.second, it->second->type);
                break;
            }
            case UpdateFlag::BIND_IME_DATA: {
                VariantUtil::GetValue(updateInfo.second, it->second->bindImeData);
                break;
            }
            case UpdateFlag::UIEXTENSION_HOST_WINDOW_PID: {
                VariantUtil::GetValue(updateInfo.second, it->second->uiExtensionHostPid);
                break;
            }
            case UpdateFlag::CLIENT_GROUP_ID: {
                VariantUtil::GetValue(updateInfo.second, it->second->clientGroupId);
                break;
            }
            case UpdateFlag::REQUEST_KEYBOARD_REASON: {
                VariantUtil::GetValue(updateInfo.second, it->second->config.requestKeyboardReason);
                break;
            }
            default:
                break;
        }
    }
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientInfo(pid_t pid)
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto iter = std::find_if(
        mapClients_.begin(), mapClients_.end(), [pid](const auto &mapClient) { return mapClient.second->pid == pid; });
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("not found.");
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientInfoByHostPid(pid_t hostPid)
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto iter = std::find_if(mapClients_.begin(), mapClients_.end(), [hostPid](const auto &mapClient) {
        auto clientInfo = mapClient.second;
        return clientInfo != nullptr && clientInfo->uiExtensionHostPid == hostPid;
    });
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("not found.");
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientInfoByBindIme(pid_t bindImePid)
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto iter = std::find_if(mapClients_.begin(), mapClients_.end(), [bindImePid](const auto &mapClient) {
        auto clientInfo = mapClient.second;
        return clientInfo != nullptr && clientInfo->bindImeData != nullptr
               && clientInfo->bindImeData->pid == bindImePid;
    });
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("not found.");
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientInfoBoundRealIme()
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto iter = std::find_if(mapClients_.begin(), mapClients_.end(), [](const auto &mapClient) {
        auto clientInfo = mapClient.second;
        return clientInfo != nullptr && clientInfo->bindImeData != nullptr && clientInfo->bindImeData->IsRealIme();
    });
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("not found.");
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetCurrentClientInfoBoundRealIme()
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto currentClient = GetCurrentClient();
    if (currentClient == nullptr) {
        IMSA_HILOGD("has no currentClient.");
        return nullptr;
    }
    auto iter = mapClients_.find(currentClient->AsObject());
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("has no current client info.");
        return nullptr;
    }
    auto clientInfo = iter->second;
    if (clientInfo == nullptr) {
        IMSA_HILOGD("clientInfo is nullptr.");
        return nullptr;
    }
    if (clientInfo->bindImeData != nullptr && clientInfo->bindImeData->IsRealIme()) {
        return clientInfo;
    }
    return nullptr;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientBoundImeByWindowId(uint32_t windowId)
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto iter = std::find_if(mapClients_.begin(), mapClients_.end(), [windowId](const auto &mapClient) {
        auto clientInfo = mapClient.second;
        return clientInfo != nullptr && clientInfo->config.inputAttribute.windowId == windowId
               && clientInfo->bindImeData != nullptr;
    });
    if (iter == mapClients_.end()) {
        IMSA_HILOGD("not found.");
        return nullptr;
    }
    return iter->second;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetCurrentClientInfoByWindowId(uint32_t windowId)
{
    auto clientInfo = GetCurrentClientInfo();
    if (clientInfo == nullptr) {
        return nullptr;
    }
    if (clientInfo->config.inputAttribute.windowId == windowId) {
        return clientInfo;
    }
    return nullptr;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetCurrentClientInfo()
{
    auto client = GetCurrentClient();
    if (client == nullptr) {
        IMSA_HILOGD("no client in bound state.");
        return nullptr;
    }
    return GetClientInfo(client->AsObject());
}

int64_t ClientGroup::GetCurrentClientPid()
{
    auto clientInfo = GetCurrentClientInfo();
    if (clientInfo == nullptr) {
        IMSA_HILOGD("current client info not found");
        return INVALID_PID;
    }
    return clientInfo->pid;
}

int64_t ClientGroup::GetInactiveClientPid()
{
    auto client = GetInactiveClient();
    if (client == nullptr) {
        IMSA_HILOGD("no inactive client");
        return INVALID_PID;
    }
    auto clientInfo = GetClientInfo(client->AsObject());
    if (clientInfo == nullptr) {
        IMSA_HILOGD("client info not found");
        return INVALID_PID;
    }
    return clientInfo->pid;
}
// LCOV_EXCL_STOP
bool ClientGroup::IsClientExist(sptr<IRemoteObject> inputClient)
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    return mapClients_.find(inputClient) != mapClients_.end();
}

std::tuple<bool, uint64_t, bool> ClientGroup::IsNotifyInputStop(const sptr<IInputClient> &client)
{
    if (client == nullptr) {
        IMSA_HILOGE("client is nullptr.");
        return { false, ImfCommonConst::DEFAULT_DISPLAY_ID, false };
    }
    auto clientInfo = GetClientInfo(client->AsObject());
    if (clientInfo == nullptr) {
        IMSA_HILOGE("clientInfo is nullptr.");
        return { false, ImfCommonConst::DEFAULT_DISPLAY_ID, false };
    }
    bool isRealIme = clientInfo->bindImeData != nullptr && clientInfo->bindImeData->IsRealIme();
    if (IsSameClient(client, GetCurrentClient())) {
        return { true, clientInfo->config.inputAttribute.editorDisplayId, isRealIme };
    }
    if (GetCurrentClient() == nullptr && IsSameClient(client, GetInactiveClient())) {
        return { true, clientInfo->config.inputAttribute.editorDisplayId, isRealIme };
    }
    return { false, clientInfo->config.inputAttribute.editorDisplayId, isRealIme };
}

sptr<IInputClient> ClientGroup::GetCurrentClient()
{
    IMSA_HILOGD("get current client.");
    std::lock_guard<std::mutex> lock(currentClientLock_);
    return currentClient_;
}
// LCOV_EXCL_START
void ClientGroup::SetCurrentClient(sptr<IInputClient> client)
{
    IMSA_HILOGD("set current client.");
    std::lock_guard<std::mutex> lock(currentClientLock_);
    currentClient_ = client;
}
// LCOV_EXCL_STOP
sptr<IInputClient> ClientGroup::GetInactiveClient()
{
    std::lock_guard<std::mutex> lock(inactiveClientLock_);
    return inactiveClient_;
}
// LCOV_EXCL_START
void ClientGroup::SetInactiveClient(sptr<IInputClient> client)
{
    IMSA_HILOGD("set inactive client.");
    std::lock_guard<std::mutex> lock(inactiveClientLock_);
    inactiveClient_ = client;
}

bool ClientGroup::IsCurClientFocused(int32_t pid, int32_t uid)
{
    auto clientInfo = GetCurrentClientInfo();
    if (clientInfo == nullptr) {
        IMSA_HILOGE("failed to get cur client info!");
        return false;
    }
    auto identityChecker = std::make_shared<IdentityCheckerImpl>();
    if (clientInfo->uiExtensionTokenId != IMF_INVALID_TOKENID &&
        identityChecker->IsFocusedUIExtension(clientInfo->uiExtensionTokenId, clientInfo->userID)) {
        IMSA_HILOGI("UIExtension focused");
        return true;
    }
    return clientInfo->pid == pid && clientInfo->uid == uid;
}

bool ClientGroup::IsCurClientUnFocused(int32_t pid, int32_t uid)
{
    auto clientInfo = GetCurrentClientInfo();
    if (clientInfo == nullptr) {
        IMSA_HILOGE("failed to get cur client info!");
        return false;
    }
    auto identityChecker = std::make_shared<IdentityCheckerImpl>();
    if (clientInfo->uiExtensionTokenId != IMF_INVALID_TOKENID
        && !identityChecker->IsFocusedUIExtension(clientInfo->uiExtensionTokenId, clientInfo->userID)) {
        IMSA_HILOGI("UIExtension UnFocused.");
        return true;
    }
    return clientInfo->pid == pid && clientInfo->uid == uid;
}

std::shared_ptr<InputClientInfo> ClientGroup::GetClientInfo(sptr<IRemoteObject> inputClient)
{
    if (inputClient == nullptr) {
        IMSA_HILOGE("inputClient is nullptr!");
        return nullptr;
    }
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    auto it = mapClients_.find(inputClient);
    if (it == mapClients_.end()) {
        IMSA_HILOGD("client not found.");
        return nullptr;
    }
    return it->second;
}

std::map<sptr<IRemoteObject>, std::shared_ptr<InputClientInfo>> ClientGroup::GetClientMap()
{
    std::lock_guard<std::recursive_mutex> lock(mtx_);
    return mapClients_;
}

bool ClientGroup::IsSameClient(sptr<IInputClient> source, sptr<IInputClient> dest)
{
    return source != nullptr && dest != nullptr && source->AsObject() == dest->AsObject();
}
// LCOV_EXCL_START
void ClientGroup::OnClientDied(sptr<IInputClient> remote)
{
    std::lock_guard<std::mutex> lock(clientDiedLock_);
    if (clientDiedHandler_ == nullptr) {
        return;
    }
    clientDiedHandler_(remote);
}
// LCOV_EXCL_STOP
} // namespace MiscServices
} // namespace OHOS