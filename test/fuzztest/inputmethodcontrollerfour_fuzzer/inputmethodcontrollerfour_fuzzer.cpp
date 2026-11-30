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
#include "input_method_controller.h"
#include "input_method_system_ability_proxy.h"
#include "input_client_service_impl.h"

#include "inputmethodcontrollerfour_fuzzer.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <thread>

#include "fuzzer/FuzzedDataProvider.h"
#include "global.h"
#include "input_attribute.h"
#include "key_event.h"
#include "message_parcel.h"
#include "text_listener.h"

using namespace OHOS::MiscServices;
namespace OHOS {
constexpr int32_t WAIT_TIME = 200;
constexpr size_t THRESHOLD = 10;

void TestAttachWithTextConfig(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    bool isShowKeyboard = provider.ConsumeBool();
    TextConfig textConfig;
    textConfig.inputAttribute.inputPattern = provider.ConsumeIntegral<int32_t>();
    textConfig.inputAttribute.enterKeyType = provider.ConsumeIntegral<int32_t>();
    textConfig.cursorInfo.left = provider.ConsumeFloatingPoint<double>();
    textConfig.cursorInfo.top = provider.ConsumeFloatingPoint<double>();
    textConfig.cursorInfo.width = provider.ConsumeFloatingPoint<double>();
    textConfig.cursorInfo.height = provider.ConsumeFloatingPoint<double>();
    textConfig.range.start = provider.ConsumeIntegral<int32_t>();
    textConfig.range.end = provider.ConsumeIntegral<int32_t>();
    textConfig.windowId = provider.ConsumeIntegral<uint32_t>();
    imc->Attach(textListener, isShowKeyboard, textConfig);
}

void TestShowTextInput(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    imc->ShowTextInput();
}

void TestHideTextInput(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    imc->HideTextInput();
}

void TestSoftKeyboard(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    uint64_t displayId = provider.ConsumeIntegral<uint64_t>();
    imc->ShowSoftKeyboard();
    imc->ShowSoftKeyboard(displayId);
    imc->HideSoftKeyboard();
    imc->HideSoftKeyboard(displayId);
}

void TestDeprecatedShowHide(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    imc->ShowCurrentInput();
    imc->HideCurrentInput();
}

void TestClose(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    int32_t clientSessionId = provider.ConsumeIntegral<int32_t>();
    imc->Close();
    imc->Close(clientSessionId);
}

void TestTextOperation(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    std::string fuzzedString = provider.ConsumeRandomLengthString(256);
    std::u16string u16Text(fuzzedString.begin(), fuzzedString.end());
    int32_t length = provider.ConsumeIntegral<int32_t>();
    imc->InsertText(u16Text);
    imc->DeleteForward(length);
    imc->DeleteBackward(length);
    Direction direction = static_cast<Direction>(provider.ConsumeIntegralInRange<int32_t>(1, 4));
    imc->MoveCursor(direction);
    int32_t start = provider.ConsumeIntegral<int32_t>();
    int32_t end = provider.ConsumeIntegral<int32_t>();
    imc->SelectByRange(start, end);
    int32_t moveDirection = provider.ConsumeIntegral<int32_t>();
    int32_t cursorMoveSkip = provider.ConsumeIntegral<int32_t>();
    imc->SelectByMovement(moveDirection, cursorMoveSkip);
}

void TestKeyboardStatusNotify(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    KeyboardStatus status = static_cast<KeyboardStatus>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    imc->SendKeyboardStatus(status);
    PanelStatusInfo info;
    info.keyboardType = static_cast<KeyboardType>(provider.ConsumeIntegralInRange<int32_t>(0, 1));
    info.panelInfo.panelType = static_cast<PanelType>(provider.ConsumeIntegralInRange<int32_t>(0, 1));
    info.panelInfo.panelFlag = static_cast<PanelFlag>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    info.visible = provider.ConsumeBool();
    info.trigger = static_cast<Trigger>(provider.ConsumeIntegralInRange<int32_t>(0, 3));
    imc->NotifyPanelStatusInfo(info);
    uint32_t height = provider.ConsumeIntegral<uint32_t>();
    imc->NotifyKeyboardHeight(height);
}

void TestGetConfigInfo(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    TextTotalConfig textConfig;
    imc->GetTextConfig(textConfig);
    CursorInfo cursorInfo;
    imc->GetCursorInfo(cursorInfo);
    imc->GetCurrentCursorInfo(cursorInfo);
}

void TestInputMethodState(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->WasAttached();
    int32_t userId = provider.ConsumeIntegral<int32_t>();
    imc->IsDefaultImeSet(userId);
    EnabledStatus status = static_cast<EnabledStatus>(provider.ConsumeIntegralInRange<int32_t>(0, 2));
    imc->GetInputMethodState(status);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::sptr<InputMethodController> imc = InputMethodController::GetInstance();
    std::this_thread::sleep_for(std::chrono::milliseconds(OHOS::WAIT_TIME));
    OHOS::TestAttachWithTextConfig(imc, provider);
    OHOS::TestShowTextInput(imc, provider);
    OHOS::TestHideTextInput(imc, provider);
    OHOS::TestSoftKeyboard(imc, provider);
    OHOS::TestDeprecatedShowHide(imc, provider);
    OHOS::TestClose(imc, provider);
    OHOS::TestTextOperation(imc, provider);
    OHOS::TestKeyboardStatusNotify(imc, provider);
    OHOS::TestGetConfigInfo(imc, provider);
    OHOS::TestInputMethodState(imc, provider);
    return 0;
}
