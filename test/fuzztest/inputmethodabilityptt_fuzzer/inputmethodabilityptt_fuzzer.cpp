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

#include "inputmethodabilityptt_fuzzer.h"

#include <cstdint>
#include <initializer_list>
#include <memory>
#include <new>
#include <string>

#include "input_method_ability.h"
#include "input_method_system_ability_proxy.h"
#include "ipc_object_stub.h"

using namespace OHOS::MiscServices;
namespace OHOS {
namespace {
using MMI::KeyEvent;

constexpr int32_t MAX_KEY_EVENT_COUNT = 6;

class PttAvailabilityProxy final : public InputMethodSystemAbilityProxy {
public:
    PttAvailabilityProxy() : InputMethodSystemAbilityProxy(nullptr) { }

    ErrCode IsPttGestureAvailable(const sptr<IRemoteObject> &, bool &available) override
    {
        available = available_;
        return result_;
    }

    bool available_ { true };
    ErrCode result_ { ERR_OK };
};

class PttTextChannel final : public InputDataChannelProxy {
public:
    explicit PttTextChannel(const ResponseInfo &readResponse)
        : InputDataChannelProxy(nullptr), readResponse_(readResponse)
    {
    }

    void SetResponseTarget(const std::shared_ptr<InputDataChannelProxyWrap> &target)
    {
        responseTarget_ = target;
    }

    ErrCode GetTextBeforeCursor(int32_t, uint64_t messageId, const sptr<IRemoteObject> &) override
    {
        return Reply(messageId, readResponse_);
    }

    ErrCode DeleteForward(int32_t, uint64_t messageId, const sptr<IRemoteObject> &) override
    {
        return Reply(messageId, {});
    }

private:
    ErrCode Reply(uint64_t messageId, const ResponseInfo &response)
    {
        auto target = responseTarget_.lock();
        return target == nullptr ? ErrorCode::ERROR_NULL_POINTER : target->HandleResponse(messageId, response);
    }

    const ResponseInfo readResponse_;
    std::weak_ptr<InputDataChannelProxyWrap> responseTarget_;
};

std::shared_ptr<KeyEvent> MakeKeyEvent(int32_t code, int32_t action, std::initializer_list<int32_t> pressedKeys = {})
{
    auto keyEvent = KeyEvent::Create();
    if (keyEvent == nullptr) {
        return nullptr;
    }
    keyEvent->SetKeyCode(code);
    keyEvent->SetKeyAction(action);
    for (int32_t pressedKey : pressedKeys) {
        KeyEvent::KeyItem item;
        item.SetKeyCode(pressedKey);
        item.SetPressed(true);
        keyEvent->AddKeyItem(item);
    }
    return keyEvent;
}

std::shared_ptr<KeyEvent> ConsumeKeyEvent(FuzzedDataProvider &provider)
{
    const int32_t actions[] = { KeyEvent::KEY_ACTION_DOWN, KeyEvent::KEY_ACTION_UP };
    const int32_t code = provider.ConsumeBool() ? KeyEvent::KEYCODE_SPACE : provider.ConsumeIntegral<int32_t>();
    const int32_t action =
        provider.ConsumeBool() ? provider.PickValueInArray(actions) : provider.ConsumeIntegral<int32_t>();
    if (action != KeyEvent::KEY_ACTION_DOWN || !provider.ConsumeBool()) {
        return MakeKeyEvent(code, action);
    }
    if (provider.ConsumeBool()) {
        return MakeKeyEvent(code, action, { code, KeyEvent::KEYCODE_A });
    }
    return MakeKeyEvent(code, action, { code });
}

void FuzzLongPress(InputMethodAbility &ability, FuzzedDataProvider &provider)
{
    const char *texts[] = { "", "a", " " };
    const int32_t result = provider.ConsumeBool() ? ErrorCode::NO_ERROR : ErrorCode::ERROR_CLIENT_NULL_POINTER;
    const ResponseInfo response { result, std::string(provider.PickValueInArray(texts)) };
    auto textChannel = std::make_shared<PttTextChannel>(response);
    auto channelWrap = std::make_shared<InputDataChannelProxyWrap>(textChannel, nullptr);
    textChannel->SetResponseTarget(channelWrap);
    ability.dataChannelProxyWrap_ = channelWrap;
    ability.OnPttLongPress();
}
} // namespace

void FuzzInputMethodAbilityPtt(FuzzedDataProvider &provider)
{
    InputMethodAbility ability;
    const sptr<PttAvailabilityProxy> proxy = new (std::nothrow) PttAvailabilityProxy();
    const sptr<IRemoteObject> channel = new (std::nothrow) IPCObjectStub(u"OHOS.MiscServices.PttTestChannel");
    if (proxy == nullptr || channel == nullptr) {
        return;
    }
    ability.abilityManager_ = proxy;

    ability.IsOnlySpacePressed(nullptr);
    ability.IsPttGestureAvailable(nullptr);
    const auto spaceDown =
        MakeKeyEvent(KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE });
    const auto spaceUp = MakeKeyEvent(KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_UP);
    if (spaceDown == nullptr || spaceUp == nullptr) {
        return;
    }
    int32_t result = ErrorCode::NO_ERROR;
    const uint64_t callbackId = provider.ConsumeIntegral<uint64_t>();
    ability.HandlePttKeyEvent(spaceDown, callbackId, channel, result);
    ability.HandlePttKeyEvent(spaceDown, callbackId, nullptr, result);
    ability.OnPttGestureCancelled();
    ability.HandlePttKeyEvent(spaceUp, callbackId, channel, result);

    proxy->available_ = provider.ConsumeBool();
    proxy->result_ = provider.ConsumeBool() ? ERR_OK : ErrorCode::ERROR_BAD_PARAMETERS;
    ability.IsPttGestureAvailable(channel);
    const int32_t keyEventCount = provider.ConsumeIntegralInRange<int32_t>(1, MAX_KEY_EVENT_COUNT);
    for (int32_t index = 0; index < keyEventCount; ++index) {
        if (provider.remaining_bytes() == 0) {
            break;
        }
        const auto keyEvent = ConsumeKeyEvent(provider);
        if (keyEvent == nullptr) {
            continue;
        }
        ability.IsOnlySpacePressed(keyEvent);
        ability.HandlePttKeyEvent(keyEvent, callbackId, channel, result);
    }

    ability.OnPttGestureCancelled();
    ability.ResetPttKeyEventTracking();
    ability.OnPttLongPress();
    FuzzLongPress(ability, provider);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzInputMethodAbilityPtt(provider);
    return 0;
}
