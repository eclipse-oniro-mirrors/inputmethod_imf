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
#include "mock_window_adapter.h"

#include "global.h"
#include "window_adapter.h"

namespace OHOS {
namespace Rosen {
bool WindowVisibilityInfo::Marshalling(Parcel& parcel) const
{
    return true;
}
} // namespace Rosen
} // namespace OHOS

namespace OHOS {
namespace MiscServices {

struct MockWindowState {
    bool getWindowSuccess = true;
    int32_t windowId = 100;
    int32_t windowCount = 1;
    int32_t isMultiWindowRet = 0;
    bool isMultiWindow = false;
};

static MockWindowState g_state;

void SetMockWindowAdapter(bool getWindowSuccess, int32_t windowId, int32_t windowCount,
    int32_t isMultiWindowRet, bool isMultiWindow)
{
    g_state.getWindowSuccess = getWindowSuccess;
    g_state.windowId = windowId;
    g_state.windowCount = windowCount;
    g_state.isMultiWindowRet = isMultiWindowRet;
    g_state.isMultiWindow = isMultiWindow;
}

WindowAdapter::~WindowAdapter() = default;

WindowAdapter &WindowAdapter::GetInstance()
{
    static WindowAdapter instance;
    return instance;
}

void WindowAdapter::GetFocusInfo(OHOS::Rosen::FocusChangeInfo &focusInfo, int32_t userId, uint64_t displayId) {}

uint64_t WindowAdapter::GetDisplayIdByPid(int64_t callingPid, int32_t userId)
{
    return DEFAULT_DISPLAY_ID;
}

uint64_t WindowAdapter::GetDisplayIdByWindowId(int32_t callingWindowId, int32_t userId)
{
    return DEFAULT_DISPLAY_ID;
}

bool WindowAdapter::GetDisplayId(int64_t callingWindowId, uint64_t &displayId, int32_t userId)
{
    return false;
}

uint64_t WindowAdapter::GetDisplayIdWithCorrect(int32_t windowId, uint64_t displayId, int32_t userId)
{
    return displayId;
}

uint64_t WindowAdapter::GetDisplayIdByToken(sptr<IRemoteObject> abilityToken, int32_t userId)
{
    return DEFAULT_DISPLAY_ID;
}

bool WindowAdapter::ListWindowInfo(std::vector<sptr<OHOS::Rosen::WindowInfo>> &windowInfos, int32_t userId)
{
    return false;
}
bool WindowAdapter::GetWindowInfosByPid(
    int64_t pid, int32_t userId, std::vector<sptr<OHOS::Rosen::WindowInfo>> &windowInfos)
{
    if (!g_state.getWindowSuccess) {
        return false;
    }
    for (int32_t i = 0; i < g_state.windowCount; i++) {
        // -999 represent abnormal windowId
        if (g_state.windowId == -999) {
            windowInfos.push_back(nullptr);
        } else {
            auto info = sptr<OHOS::Rosen::WindowInfo>(new OHOS::Rosen::WindowInfo());
            info->windowMetaInfo.windowId = g_state.windowId + i;
            windowInfos.push_back(info);
        }
    }
    return true;
}

int32_t WindowAdapter::GetAllFocusWindowInfos(std::vector<Rosen::FocusChangeInfo> &focusWindowInfos, int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

sptr<OHOS::Rosen::WindowInfo> WindowAdapter::GetFocusedWindowInfo(uint64_t displayId, int32_t userId)
{
    return nullptr;
}

bool WindowAdapter::IsDefaultDisplayGroup(uint64_t displayId, int32_t userId)
{
    return displayId == DEFAULT_DISPLAY_ID;
}

uint64_t WindowAdapter::GetDisplayGroupId(uint64_t displayId, int32_t userId)
{
    return DEFAULT_DISPLAY_GROUP_ID;
}

int32_t WindowAdapter::GetDisplayGroupId(uint32_t windowId, int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

bool WindowAdapter::IsDisplayGroupIdExist(uint64_t displayGroupId, int32_t userId)
{
    return false;
}

bool WindowAdapter::IsDisplayIdExist(uint64_t displayId, int32_t userId)
{
    return false;
}

int32_t WindowAdapter::StoreAllDisplayGroupInfos(int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

void WindowAdapter::OnDisplayGroupInfoChanged(uint64_t displayId, uint64_t displayGroupId, bool isAdd, int32_t userId)
{
}

int32_t WindowAdapter::RegisterAllGroupInfoChangedListener(int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

int32_t WindowAdapter::RegisterWindowDisplayIdChangedListener(const WindowDisplayChangeHandler &handler, int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

int32_t WindowAdapter::RegisterVisibilityChangedListener(int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

int32_t WindowAdapter::IsMultiWindowApp(uint32_t windowId, int32_t userId, bool &isMultiWindow)
{
    isMultiWindow = g_state.isMultiWindow;
    return g_state.isMultiWindowRet;
}

int32_t WindowAdapter::GetDisplayGroupIdWithRetry(uint64_t displayId, int32_t userId, uint64_t &displayGroupId)
{
    displayGroupId = DEFAULT_DISPLAY_GROUP_ID;
    return ErrorCode::NO_ERROR;
}

void WindowAdapter::WindowDisplayChangedListenerImpl::OnWindowInfoChanged(
    const OHOS::Rosen::WindowInfoList &windowInfoList)
{
}

void WindowAdapter::WindowVisibilityChangedListenerImpl::OnWindowVisibilityChanged(
    const std::vector<sptr<OHOS::Rosen::WindowVisibilityInfo>> &windowVisibilityInfo)
{
}

int32_t WindowAdapter::GetAllDisplayGroupInfos(std::unordered_map<uint64_t, uint64_t> &displayGroupIds,
    std::vector<Rosen::FocusChangeInfo> &focusWindowInfos, int32_t userId)
{
    return ErrorCode::NO_ERROR;
}

void WindowAdapter::SetDisplayGroupIds(const std::unordered_map<uint64_t, uint64_t> &displayGroupIds, int32_t userId) {}

int32_t WindowAdapter::GetDisplayGroupId(uint64_t displayId, int32_t userId, uint64_t &displayGroupId)
{
    displayGroupId = DEFAULT_DISPLAY_GROUP_ID;
    return ErrorCode::NO_ERROR;
}

} // namespace MiscServices
} // namespace OHOS
