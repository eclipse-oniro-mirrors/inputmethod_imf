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

#include "background_edit_handler.h"

#include "window_adapter.h"

namespace OHOS {
namespace MiscServices {
std::shared_ptr<AppExecFwk::EventHandler> BackgroundEditHandler::eventHandler_{ nullptr };

BackgroundEditHandler &BackgroundEditHandler::GetInstance()
{
    static BackgroundEditHandler instance;
    return instance;
}

void BackgroundEditHandler::SetEventHandler(const std::shared_ptr<AppExecFwk::EventHandler> &handler)
{
    eventHandler_ = handler;
}

int32_t BackgroundEditHandler::AttachBackground(
    int32_t userId, uint32_t windowId, pid_t pid, const sptr<IInputClient> &client)
{
    auto ret = AttachBackgroundInner(userId, windowId, pid, client);
    if (ret == ErrorCode::NO_ERROR) {
        return ret;
    }
    DetachBackground(userId, pid, false);
    return ret;
}

int32_t BackgroundEditHandler::AttachBackgroundInner(
    int32_t userId, uint32_t windowId, pid_t pid, const sptr<IInputClient> &client)
{
    if (client == nullptr) {
        IMSA_HILOGE("client is nullptr!");
        return ErrorCode::ERROR_CLIENT_NULL_POINTER;
    }
    std::vector<sptr<Rosen::WindowInfo>> windowInfos;
    if (!WindowAdapter::GetWindowInfosByPid(pid, userId, windowInfos)) {
        IMSA_HILOGE("failed to get window infos, userId: %{public}d, pid: %{public}d", userId, pid);
        return ErrorCode::ERROR_CLIENT_NOT_FOUND;
    }
    if (windowInfos.size() > 1) {
        IMSA_HILOGE("multiple window infos found, userId: %{public}d, pid: %{public}d, count: %{public}u", userId, pid,
            static_cast<uint32_t>(windowInfos.size()));
        return ErrorCode::ERROR_OPERATION_NOT_ALLOWED;
    }
    auto windowInfo = windowInfos.front();
    if (windowInfo == nullptr || windowInfo->windowMetaInfo.windowId < 0) {
        IMSA_HILOGE("window info is nullptr, userId: %{public}d, pid: %{public}d", userId, pid);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (windowId != WindowAdapter::DEFAULT_WINDOW_ID
        && static_cast<uint32_t>(windowInfo->windowMetaInfo.windowId) != windowId) {
        IMSA_HILOGE("windowId mismatch, userId: %{public}d, pid: %{public}d, input: %{public}u, actual: %{public}u",
            userId, pid, windowId, windowInfo->windowMetaInfo.windowId);
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    BackgroundClientInfo info;
    info.windowId = windowInfo->windowMetaInfo.windowId;
    info.pid = pid;
    info.userId = userId;
    info.client = client;
    int32_t ret = BackgroundClientManager::GetInstance().AddClient(info);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to add background client, ret: %{public}d", ret);
        return ret;
    }
    IMSA_HILOGI(
        "attach background client, userId: %{public}d, pid: %{public}d, windowId: %{public}u", userId, pid, windowId);
    return ErrorCode::NO_ERROR;
}

void BackgroundEditHandler::DetachBackground(int32_t userId, pid_t pid, bool isNotifyKeyboardStatus)
{
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr) {
        return;
    }
    StopPromoteTimeoutTask(userId, pid, clientInfo->windowId);
    if (clientInfo->client != nullptr) {
        clientInfo->client->DetachBackground(isNotifyKeyboardStatus);
    }
    BackgroundClientManager::GetInstance().RemoveClient(pid);
}

int32_t BackgroundEditHandler::PromoteForeground(int32_t userId, pid_t pid, uint32_t windowId)
{
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr || clientInfo->windowId != windowId) {
        IMSA_HILOGE("background client not matched, userId: %{public}d, pid: %{public}d, windowId: %{public}u", userId,
            pid, windowId);
        return ErrorCode::ERROR_CLIENT_NOT_FOUND;
    }
    StartPromoteTimeoutTask(userId, pid, windowId);
    IMSA_HILOGI("promote foreground, userId: %{public}d, pid: %{public}d, windowId: %{public}u", userId, pid, windowId);
    return ErrorCode::NO_ERROR;
}

void BackgroundEditHandler::HandleAttach(int32_t userId, pid_t pid)
{
    IMSA_HILOGI("handle attach, userId: %{public}d, pid: %{public}d", userId, pid);
    std::lock_guard<std::mutex> lock(operationLock_);
    DetachBackground(userId, pid, false);
}

void BackgroundEditHandler::HandleRequestHideInput(int32_t userId, pid_t pid, uint32_t windowId)
{
    IMSA_HILOGI(
        "handle request hide input, userId: %{public}d, pid: %{public}d, windowId: %{public}u", userId, pid, windowId);
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr) {
        clientInfo = BackgroundClientManager::GetInstance().GetClientByWindowId(userId, windowId);
    }
    if (clientInfo == nullptr) {
        return;
    }
    StopPromoteTimeoutTask(userId, clientInfo->pid, clientInfo->windowId);
    if (clientInfo->client != nullptr) {
        clientInfo->client->DetachBackground(true);
    }
    BackgroundClientManager::GetInstance().RemoveClient(clientInfo->pid);
}

void BackgroundEditHandler::HandleReleaseInput(int32_t userId, pid_t pid)
{
    IMSA_HILOGI("handle release input, userId: %{public}d, pid: %{public}d", userId, pid);
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr) {
        return;
    }
    StopPromoteTimeoutTask(userId, pid, clientInfo->windowId);
    BackgroundClientManager::GetInstance().RemoveClient(pid);
}

bool BackgroundEditHandler::IsTriggerAttach(int32_t userId, pid_t pid)
{
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr) {
        IMSA_HILOGI("client not exist, userId: %{public}d, pid: %{public}d", userId, pid);
        return false;
    }
    std::vector<sptr<Rosen::WindowInfo>> windowInfos;
    if (!WindowAdapter::GetWindowInfosByPid(pid, userId, windowInfos) || windowInfos.size() > 1) {
        IMSA_HILOGI("window infos invalid, release input, userId: %{public}d, pid: %{public}d", userId, pid);
        DetachBackground(userId, pid, true);
        return false;
    }
    auto windowInfo = windowInfos.front();
    if (windowInfo == nullptr || windowInfo->windowMetaInfo.windowId < 0 ||
        static_cast<uint32_t>(windowInfo->windowMetaInfo.windowId) != clientInfo->windowId) {
        IMSA_HILOGI("windowId mismatch, release input, userId: %{public}d, pid: %{public}d", userId, pid);
        DetachBackground(userId, pid, true);
        return false;
    }
    return true;
}

int32_t BackgroundEditHandler::InjectText(int32_t userId, uint32_t windowId, const std::string &text)
{
    IMSA_HILOGI("inject text, userId: %{public}d, windowId: %{public}u", userId, windowId);
    bool isMultiWindow = false;
    auto ret = WindowAdapter::IsMultiWindowApp(windowId, userId, isMultiWindow);
    if (ret != ErrorCode::NO_ERROR) {
        return ErrorCode::ERROR_WINDOW_NOT_EXIST;
    }
    if (isMultiWindow) {
        IMSA_HILOGD("multi window, not support.");
        return ErrorCode::ERROR_WINDOW_NOT_SUPPORT_THIS_OPERATION;
    }
    auto clientInfo = BackgroundClientManager::GetInstance().GetClientByWindowId(userId, windowId);
    if (clientInfo == nullptr) {
        IMSA_HILOGE("background client not found, userId: %{public}d, windowId: %{public}u", userId, windowId);
        return ErrorCode::ERROR_CLIENT_NOT_FOUND;
    }
    if (clientInfo->client == nullptr) {
        IMSA_HILOGE("client is nullptr");
        return ErrorCode::ERROR_CLIENT_NULL_POINTER;
    }
    return clientInfo->client->OnExecTextInteraction(text);
}

std::string BackgroundEditHandler::MakePromoteTaskName(int32_t userId, pid_t pid, uint32_t windowId)
{
    return std::string(PROMOTE_TIMEOUT_TASK) + "_" + std::to_string(userId) + "_" + std::to_string(pid) + "_"
           + std::to_string(windowId);
}

void BackgroundEditHandler::StartPromoteTimeoutTask(int32_t userId, pid_t pid, uint32_t windowId)
{
    if (eventHandler_ == nullptr) {
        IMSA_HILOGE("eventHandler is nullptr.");
        return;
    }
    auto taskName = MakePromoteTaskName(userId, pid, windowId);
    eventHandler_->RemoveTask(taskName);
    auto ret = eventHandler_->PostTask([this, userId, pid, windowId] { OnPromoteTimeout(userId, pid, windowId); },
        taskName, PROMOTE_TIMEOUT_MS, AppExecFwk::EventQueue::Priority::VIP);
    if (!ret) {
        IMSA_HILOGE("failed to post promote timeout task, userId: %{public}d, pid: %{public}d, windowId: %{public}u",
            userId, pid, windowId);
    }
}

void BackgroundEditHandler::StopPromoteTimeoutTask(int32_t userId, pid_t pid, uint32_t windowId)
{
    if (eventHandler_ == nullptr) {
        return;
    }
    eventHandler_->RemoveTask(MakePromoteTaskName(userId, pid, windowId));
}

void BackgroundEditHandler::OnPromoteTimeout(int32_t userId, pid_t pid, uint32_t windowId)
{
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, pid);
    if (clientInfo == nullptr || clientInfo->windowId != windowId) {
        IMSA_HILOGD("client not found, skip timeout, userId: %{public}d, pid: %{public}d, windowId: %{public}u",
            userId, pid, windowId);
        return;
    }
    IMSA_HILOGI("promote timeout, userId: %{public}d, pid: %{public}d, windowId: %{public}u", userId, pid, windowId);
    if (clientInfo->client != nullptr) {
        clientInfo->client->TriggerAttach();
    }
    BackgroundClientManager::GetInstance().RemoveClient(pid);
    IMSA_HILOGI("remove background client after timeout, userId: %{public}d, pid: %{public}d, windowId: %{public}u",
        userId, pid, windowId);
}

void BackgroundEditHandler::OnWindowVisibilityChanged(
    int32_t userId, const std::vector<sptr<OHOS::Rosen::WindowVisibilityInfo>> &windowVisibilityInfo)
{
    std::vector<std::shared_ptr<BackgroundClientInfo>> matchedClients;
    for (const auto &info : windowVisibilityInfo) {
        if (info == nullptr) {
            continue;
        }
        auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, info->pid_);
        if (clientInfo == nullptr) {
            continue;
        }
        std::vector<sptr<Rosen::WindowInfo>> windowInfos;
        if (!WindowAdapter::GetWindowInfosByPid(info->pid_, userId, windowInfos)) {
            continue;
        }
        if (windowInfos.size() <= 1) {
            continue;
        }
        matchedClients.push_back(clientInfo);
    }
    std::lock_guard<std::mutex> lock(operationLock_);
    for (const auto &matched : matchedClients) {
        auto clientInfo = BackgroundClientManager::GetInstance().GetClient(userId, matched->pid);
        if (clientInfo == nullptr) {
            continue;
        }
        IMSA_HILOGI(
            "multiple windows found, deactivate client, userId: %{public}d, pid: %{public}d", userId, clientInfo->pid);
        DetachBackground(userId, matched->pid, true);
    }
}
} // namespace MiscServices
} // namespace OHOS
