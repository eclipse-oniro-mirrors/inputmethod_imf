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
#include "input_method_agent_service_impl.h"
#include "input_method_core_service_impl.h"
#include "input_method_tools.h"
#include "iservice_registry.h"
#include "message_parcel.h"
#include "nativetoken_kit.h"
#include "system_ability_definition.h"
#include "systemabilitymethodtwo_fuzzer.h"
#include "system_cmd_channel_service_impl.h"
#include "text_listener.h"
#include "token_setproc.h"

using namespace OHOS::Security::AccessToken;
using namespace OHOS::MiscServices;
namespace OHOS {
std::atomic_bool g_isInitializeTwo = false;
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
    if (!g_isInitializeTwo.load()) {
        imsa->Initialize();
        imsa->InitServiceHandler();
        imsa->state_ = ServiceRunningState::STATE_RUNNING;
        g_isInitializeTwo.store(true);
    }
    GrantNativePermission();
    return imsa;
}

void FuzzIsKeyboardCallingProcess(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t pid = provider.ConsumeIntegral<int32_t>();
    uint32_t windowId = provider.ConsumeIntegral<uint32_t>();
    bool isKeyboardCallingProcess = provider.ConsumeBool();
    imsa->IsKeyboardCallingProcess(pid, windowId, isKeyboardCallingProcess);
}

void FuzzIsCapacitySupport(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t capacity = provider.ConsumeIntegralInRange<int32_t>(
        0, static_cast<int32_t>(CapacityType::END) - 1);
    bool isSupport = provider.ConsumeBool();
    imsa->IsCapacitySupport(capacity, isSupport);
}

void FuzzGetCursorInfo(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t userId = provider.ConsumeIntegral<int32_t>();
    CursorInfoInner cursorInfo;
    imsa->GetCursorInfo(userId, cursorInfo);
}

void FuzzSetEDCDefaultInputMethod(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    std::string edcBackupImeName = provider.ConsumeRandomLengthString(128);
    imsa->SetEDCDefaultInputMethod(edcBackupImeName);
}

void FuzzExecTextInteraction(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    std::string text = provider.ConsumeRandomLengthString(256);
    imsa->ExecTextInteraction(text);
}

void FuzzIsPttGestureAvailable(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    sptr<SystemCmdChannelServiceImpl> channel = new (std::nothrow) SystemCmdChannelServiceImpl();
    if (channel == nullptr) {
        return;
    }
    bool resultValue = provider.ConsumeBool();
    imsa->IsPttGestureAvailable(channel->AsObject(), resultValue);
}

void FuzzRequestSystemInputCapability(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    int32_t type = provider.ConsumeIntegralInRange<int32_t>(
        0, static_cast<int32_t>(InputType::END) - 1);
    imsa->RequestSystemInputCapability(type);
}

void FuzzRegisterInAppProxyIme(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    RegisterOptions options;
    sptr<IInputMethodCore> core = new (std::nothrow) InputMethodCoreServiceImpl();
    if (core == nullptr) {
        return;
    }
    sptr<InputMethodAgentStub> agent = new (std::nothrow) InputMethodAgentServiceImpl();
    imsa->RegisterInAppProxyIme(options, core, agent->AsObject());
}

void FuzzShowCurrentInputByDisplay(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    uint64_t displayId = provider.ConsumeIntegral<uint64_t>();
    uint32_t type = provider.ConsumeIntegral<uint32_t>();
    bool isStylusActivation = provider.ConsumeBool();
    imsa->ShowCurrentInput(displayId, type, isStylusActivation);
}

void FuzzNotifyImeModalWindowStateChanged(FuzzedDataProvider &provider)
{
    auto imsa = EnsureImsa();
    if (imsa == nullptr) {
        return;
    }
    std::string bundleName = provider.ConsumeRandomLengthString(128);
    int32_t state = provider.ConsumeIntegral<int32_t>();
    imsa->NotifyImeModalWindowStateChanged(bundleName, state);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzIsKeyboardCallingProcess(provider);
    OHOS::FuzzIsCapacitySupport(provider);
    OHOS::FuzzGetCursorInfo(provider);
    OHOS::FuzzSetEDCDefaultInputMethod(provider);
    OHOS::FuzzExecTextInteraction(provider);
    OHOS::FuzzIsPttGestureAvailable(provider);
    OHOS::FuzzRequestSystemInputCapability(provider);
    OHOS::FuzzRegisterInAppProxyIme(provider);
    OHOS::FuzzShowCurrentInputByDisplay(provider);
    OHOS::FuzzNotifyImeModalWindowStateChanged(provider);
    return 0;
}
