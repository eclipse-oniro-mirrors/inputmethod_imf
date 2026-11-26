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

#include "pttcontroller_fuzzer.h"

#include <cstdint>

#include "ptt_controller.h"

using namespace OHOS::MiscServices;
namespace OHOS {
namespace {
using MMI::KeyEvent;

constexpr int32_t MAX_OPERATION_COUNT = 48;
constexpr size_t MAX_PRESSED_KEY_COUNT = 8;
const KeyboardEventInfo SPACE_DOWN { KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE } };
const KeyboardEventInfo SPACE_UP { KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_UP, {} };

enum class Operation : uint8_t {
    KEY_EVENT,
    TIMEOUT,
    SUPPRESS_UNTIL_SPACE_UP,
    GET_STATE,
    RESET,
};

KeyboardEventInfo ConsumeKeyboardEvent(FuzzedDataProvider &provider)
{
    static const KeyboardEventInfo events[] = {
        SPACE_DOWN,
        SPACE_UP,
        {KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE, KeyEvent::KEYCODE_A }},
        { KeyEvent::KEYCODE_A,    KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE, KeyEvent::KEYCODE_A }},
    };
    if (provider.ConsumeBool()) {
        return provider.PickValueInArray(events);
    }
    KeyboardEventInfo eventInfo;
    eventInfo.keyCode = provider.ConsumeIntegral<int32_t>();
    eventInfo.keyAction = provider.ConsumeIntegral<int32_t>();
    size_t pressedCount = provider.ConsumeIntegralInRange<size_t>(0, MAX_PRESSED_KEY_COUNT);
    eventInfo.pressedKeys.reserve(pressedCount);
    for (size_t index = 0; index < pressedCount; ++index) {
        eventInfo.pressedKeys.push_back(provider.ConsumeIntegral<int32_t>());
    }
    return eventInfo;
}

void HandleOneOperation(PttController &controller, FuzzedDataProvider &provider)
{
    constexpr Operation operations[] = {
        Operation::KEY_EVENT,
        Operation::TIMEOUT,
        Operation::SUPPRESS_UNTIL_SPACE_UP,
        Operation::GET_STATE,
        Operation::RESET,
    };
    switch (provider.PickValueInArray(operations)) {
        case Operation::KEY_EVENT:
            controller.HandleKeyEvent(ConsumeKeyboardEvent(provider));
            break;
        case Operation::TIMEOUT:
            controller.HandleTimeout();
            break;
        case Operation::SUPPRESS_UNTIL_SPACE_UP:
            controller.SuppressUntilSpaceUp();
            break;
        case Operation::GET_STATE:
            controller.GetState();
            break;
        case Operation::RESET:
            controller.Reset();
            break;
    }
}
} // namespace

void FuzzPttController(FuzzedDataProvider &provider)
{
    PttController controller;
    controller.HandleKeyEvent(SPACE_DOWN);
    controller.HandleTimeout();
    controller.HandleKeyEvent(SPACE_UP);

    int32_t operationCount = provider.ConsumeIntegralInRange<int32_t>(1, MAX_OPERATION_COUNT);
    for (int32_t index = 0; index < operationCount; ++index) {
        if (provider.remaining_bytes() == 0) {
            break;
        }
        HandleOneOperation(controller, provider);
    }
    PttController::StateToString(controller.GetState());
    PttController::ActionToString(static_cast<PttAction>(provider.ConsumeIntegral<uint8_t>()));
    controller.Reset();
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzPttController(provider);
    return 0;
}
