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
#include "input_method_system_ability.h"
#include "input_method_system_ability_proxy.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_ex.h>

#include "accesstoken_kit.h"
#include "fuzzer/FuzzedDataProvider.h"
#include "global.h"
#include "input_method_core_service_impl.h"
#include "input_method_tools.h"
#include "iservice_registry.h"
#include "message_parcel.h"
#include "nativetoken_kit.h"
#include "system_ability_definition.h"
#include "systemabilitymethod_fuzzer.h"
#include "system_cmd_channel_service_impl.h"
#include "text_listener.h"
#include "token_setproc.h"

using namespace OHOS::Security::AccessToken;
using namespace OHOS::MiscServices;
namespace OHOS {
std::atomic_bool g_isInitialize = false;
constexpr size_t THRESHOLD = 10;

void GrantNativePermission()
{
    const char **perms = new const char *[1];
    perms[0] = "ohos.permission.CONNECT_IME_ABILITY";
    TokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 1,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = nullptr,
        .processName = "inputmethod_imf",
        .aplStr = "system_core",
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    SetSelfTokenID(tokenId);
    AccessTokenKit::ReloadNativeTokenInfo();
    delete[] perms;
}

sptr<InputMethodSystemAbility> EnsureImsa()
{
    static sptr<InputMethodSystemAbility> imsa = new (std::nothrow) InputMethodSystemAbility();
    if (imsa == nullptr) {
        IMSA_HILOGE("failed to create InputMethodSystemAbility");
        return nullptr;
    }
    if (!g_isInitialize.load()) {
        imsa->Initialize();
        imsa->InitServiceHandler();
        imsa->state_ = ServiceRunningState::STATE_RUNNING;
        g_isInitialize.store(true);
    }
    GrantNativePermission();
    return imsa;
}

void FuzzIsCurrentIme(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    bool resultValue = provider.ConsumeBool();
    imsa->IsCurrentIme(resultValue);
}

void FuzzIsInputMethodExtension(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    bool resultValue = provider.ConsumeBool();
    imsa->IsInputMethodExtension(resultValue);
}

void FuzzStartInputTypeAsync(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t type = provider.ConsumeIntegral<int32_t>();
    bool isPersistence = provider.ConsumeBool();
    imsa->StartInputTypeAsync(type, isPersistence);
}

void FuzzConnectSystemCmd(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    sptr<SystemCmdChannelServiceImpl> channel = new (std::nothrow) SystemCmdChannelServiceImpl();
    if (channel == nullptr) {
        return;
    }
    sptr<IRemoteObject> agent;
    imsa->ConnectSystemCmd(channel->AsObject(), agent);
}

void FuzzGetSoftKeyboardInfo(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t userId = provider.ConsumeIntegral<int32_t>();
    BoundImeInfo imeInfo;
    imsa->GetSoftKeyboardInfo(userId, imeInfo);
}

void FuzzNotifyInputStart(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    InputStartInfo inputStartInfo;
    inputStartInfo.userId = provider.ConsumeIntegral<int32_t>();
    inputStartInfo.scene = static_cast<InputStartScene>(provider.ConsumeIntegralInRange<uint32_t>(0, 4));
    imsa->NotifyInputStart(inputStartInfo);
}

void FuzzNotifyInputStop(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    InputStopInfo inputStopInfo;
    inputStopInfo.scene = static_cast<InputStopScene>(provider.ConsumeIntegralInRange<uint32_t>(0, 3));
    inputStopInfo.userId = provider.ConsumeIntegral<int32_t>();
    inputStopInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    imsa->NotifyInputStop(inputStopInfo);
}

void FuzzNotifySoftKeyBoardInfoChanged(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    BoundImeInfo oldImeInfo;
    oldImeInfo.status = static_cast<InputWindowStatus>(provider.ConsumeIntegralInRange<uint32_t>(0, 2));
    oldImeInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    oldImeInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    BoundImeInfo newImeInfo;
    newImeInfo.status = static_cast<InputWindowStatus>(provider.ConsumeIntegralInRange<uint32_t>(0, 2));
    newImeInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    newImeInfo.displayId = provider.ConsumeIntegral<uint64_t>();
    imsa->NotifySoftKeyBoardInfoChanged(oldImeInfo, newImeInfo);
}

void FuzzSendPrivateData(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    ValueMap valueMap;
    std::string key = provider.ConsumeRandomLengthString(64);
    int32_t valueType = provider.ConsumeIntegralInRange<int32_t>(0, 2);
    if (valueType == 0) {
        valueMap[key] = provider.ConsumeRandomLengthString(64);
    } else if (valueType == 1) {
        valueMap[key] = provider.ConsumeBool();
    } else {
        valueMap[key] = provider.ConsumeIntegral<int32_t>();
    }
    Value value(valueMap);
    imsa->SendPrivateData(value);
}

void FuzzIsRestrictedDefaultImeByDisplay(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    uint64_t displayId = provider.ConsumeIntegral<uint64_t>();
    bool resultValue = provider.ConsumeBool();
    imsa->IsRestrictedDefaultImeByDisplay(displayId, resultValue);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzIsCurrentIme(provider);
    OHOS::FuzzIsInputMethodExtension(provider);
    OHOS::FuzzStartInputTypeAsync(provider);
    OHOS::FuzzConnectSystemCmd(provider);
    OHOS::FuzzGetSoftKeyboardInfo(provider);
    OHOS::FuzzNotifyInputStart(provider);
    OHOS::FuzzNotifyInputStop(provider);
    OHOS::FuzzNotifySoftKeyBoardInfoChanged(provider);
    OHOS::FuzzSendPrivateData(provider);
    OHOS::FuzzIsRestrictedDefaultImeByDisplay(provider);
    return 0;
}
