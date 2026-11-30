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

#ifndef SERVICES_INCLUDE_BACKGROUND_EDIT_HANDLER_H
#define SERVICES_INCLUDE_BACKGROUND_EDIT_HANDLER_H

#include <mutex>
#include <string>
#include <vector>

#include "background_client_manager.h"
#include "event_handler.h"
#include "global.h"
#include "iremote_object.h"

namespace OHOS {
namespace Rosen {
class WindowVisibilityInfo;
}
namespace MiscServices {
class BackgroundEditHandler {
public:
    static BackgroundEditHandler &GetInstance();
    static void SetEventHandler(const std::shared_ptr<AppExecFwk::EventHandler> &handler);
    int32_t AttachBackground(int32_t userId, uint32_t windowId, pid_t pid, const sptr<IInputClient> &client);
    int32_t PromoteForeground(int32_t userId, pid_t pid, uint32_t windowId);
    void HandleAttach(int32_t userId, pid_t pid);
    void HandleRequestHideInput(int32_t userId, pid_t pid, uint32_t windowId);
    void HandleReleaseInput(int32_t userId, pid_t pid);
    bool IsTriggerAttach(int32_t userId, pid_t pid);
    int32_t InjectText(int32_t userId, uint32_t windowId, const std::string &text);
    void OnWindowVisibilityChanged(
        int32_t userId, const std::vector<sptr<OHOS::Rosen::WindowVisibilityInfo>> &windowVisibilityInfo);

private:
    BackgroundEditHandler() = default;
    ~BackgroundEditHandler() = default;
    BackgroundEditHandler(const BackgroundEditHandler &) = delete;
    BackgroundEditHandler &operator=(const BackgroundEditHandler &) = delete;
    void StartPromoteTimeoutTask(int32_t userId, pid_t pid, uint32_t windowId);
    int32_t AttachBackgroundInner(int32_t userId, uint32_t windowId, pid_t pid, const sptr<IInputClient> &client);
    void DetachBackground(int32_t userId, pid_t pid, bool isNotifyKeyboardStatus);
    void StopPromoteTimeoutTask(int32_t userId, pid_t pid, uint32_t windowId);
    void OnPromoteTimeout(int32_t userId, pid_t pid, uint32_t windowId);
    static std::string MakePromoteTaskName(int32_t userId, pid_t pid, uint32_t windowId);
    static constexpr int32_t PROMOTE_TIMEOUT_MS = 300;
    static constexpr const char *PROMOTE_TIMEOUT_TASK = "BackgroundEditPromoteTimeoutTask";
    static std::shared_ptr<AppExecFwk::EventHandler> eventHandler_;
    std::mutex operationLock_;
};
} // namespace MiscServices
} // namespace OHOS
#endif // SERVICES_INCLUDE_BACKGROUND_EDIT_HANDLER_H
