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

#include "inputclientmethod_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "fuzzer/FuzzedDataProvider.h"
#include "global.h"
#include "input_client_service_impl.h"
#include "input_method_agent_service_impl.h"
#include "input_method_utils.h"
#include "input_status_info.h"
#include "input_window_info.h"
#include "message_parcel.h"
#include "panel_info.h"

using namespace OHOS::MiscServices;
namespace OHOS {
constexpr size_t THRESHOLD = 10;

void FuzzOnInputStop(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    bool isStopInactiveClient = provider.ConsumeBool();
    bool isSendKeyboardStatus = provider.ConsumeBool();
    bool isStopByMultiPreemptInProc = provider.ConsumeBool();
    mClient->OnInputStop(isStopInactiveClient, mAgentStub->AsObject(), isSendKeyboardStatus,
        isStopByMultiPreemptInProc);
}

void FuzzOnInputStopAsync(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    bool isStopInactiveClient = provider.ConsumeBool();
    bool isSendKeyboardStatus = provider.ConsumeBool();
    bool isStopByMultiPreemptInProc = provider.ConsumeBool();
    mClient->OnInputStopAsync(isStopInactiveClient, isSendKeyboardStatus, isStopByMultiPreemptInProc);
}

void FuzzOnPanelStatusChange(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    uint32_t status = provider.ConsumeIntegral<uint32_t>();
    ImeWindowInfo info {};
    info.panelInfo.panelType = static_cast<PanelType>(provider.ConsumeIntegralInRange<int32_t>(0, 1));
    info.panelInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    info.windowInfo.name = provider.ConsumeRandomLengthString(64);
    info.windowInfo.left = provider.ConsumeIntegral<int32_t>();
    info.windowInfo.top = provider.ConsumeIntegral<int32_t>();
    info.windowInfo.width = provider.ConsumeIntegral<uint32_t>();
    info.windowInfo.height = provider.ConsumeIntegral<uint32_t>();
    mClient->OnPanelStatusChange(status, info);
}

void FuzzNotifyInputStart(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    InputStartInfo inputStartInfo;
    inputStartInfo.userId = provider.ConsumeIntegral<int32_t>();
    inputStartInfo.scene = static_cast<InputStartScene>(provider.ConsumeIntegralInRange<uint32_t>(0, 4));
    mClient->NotifyInputStart(inputStartInfo);
}

void FuzzNotifyInputStop(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    InputStopInfo inputStopInfo;
    inputStopInfo.scene = static_cast<InputStopScene>(provider.ConsumeIntegralInRange<uint32_t>(0, 3));
    inputStopInfo.userId = provider.ConsumeIntegral<int32_t>();
    inputStopInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    mClient->NotifyInputStop(inputStopInfo);
}

void FuzzNotifySoftKeyBoardInfoChanged(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    int32_t userId = provider.ConsumeIntegral<int32_t>();
    BoundImeInfo oldImeInfo;
    oldImeInfo.status = static_cast<InputWindowStatus>(provider.ConsumeIntegralInRange<uint32_t>(0, 2));
    oldImeInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    oldImeInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    BoundImeInfo newImeInfo;
    newImeInfo.status = static_cast<InputWindowStatus>(provider.ConsumeIntegralInRange<uint32_t>(0, 2));
    newImeInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    newImeInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    mClient->NotifySoftKeyBoardInfoChanged(userId, oldImeInfo, newImeInfo);
}

void FuzzOnImeMirrorStop(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    mClient->OnImeMirrorStop(mAgentStub->AsObject());
}

void FuzzGetCurrentCursorInfo(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    CursorInfoInner cursorInfo;
    mClient->GetCurrentCursorInfo(cursorInfo);
}

void FuzzOnExecTextInteraction(FuzzedDataProvider &provider)
{
    sptr<InputClientStub> mClient = new InputClientServiceImpl();
    std::string text = provider.ConsumeRandomLengthString(256);
    mClient->OnExecTextInteraction(text);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzOnInputStop(provider);
    OHOS::FuzzOnInputStopAsync(provider);
    OHOS::FuzzOnPanelStatusChange(provider);
    OHOS::FuzzNotifyInputStart(provider);
    OHOS::FuzzNotifyInputStop(provider);
    OHOS::FuzzNotifySoftKeyBoardInfoChanged(provider);
    OHOS::FuzzOnImeMirrorStop(provider);
    OHOS::FuzzGetCurrentCursorInfo(provider);
    OHOS::FuzzOnExecTextInteraction(provider);
    return 0;
}
