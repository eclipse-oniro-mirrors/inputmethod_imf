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
#include "input_method_agent_service_impl.h"

#include "inputmethodcontrollerfive_fuzzer.h"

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

void TestGetCurrentInputMethodInfo(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    int32_t userId = provider.ConsumeIntegral<int32_t>();
    imc->GetCurrentInputMethod(userId);
    imc->GetCurrentInputMethodSubtype(userId);
    std::shared_ptr<Property> prop;
    imc->GetDefaultInputMethod(prop, userId);
}

void TestInputType(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    InputType type = static_cast<InputType>(provider.ConsumeIntegralInRange<int32_t>(0, 7));
    bool isPersistence = provider.ConsumeBool();
    imc->StartInputTypeAsync(type, isPersistence);
}

void TestPreviewText(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    std::string text = provider.ConsumeRandomLengthString(256);
    Range range;
    range.start = provider.ConsumeIntegral<int32_t>();
    range.end = provider.ConsumeIntegral<int32_t>();
    imc->SetPreviewText(text, range);
    PreviewTextStyleInner style;
    style.underlineStyle = provider.ConsumeIntegral<int32_t>();
    style.underlineColor = provider.ConsumeIntegral<uint32_t>();
    style.hasUnderlineColor = provider.ConsumeBool();
    imc->SetPreviewTextWithStyle(text, range, style);
    imc->FinishTextPreview();
}

void TestPrivateCommand(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    std::string key = provider.ConsumeRandomLengthString(64);
    int32_t valueType = provider.ConsumeIntegralInRange<int32_t>(0, 2);
    if (valueType == 0) {
        privateCommand[key] = provider.ConsumeRandomLengthString(64);
    } else if (valueType == 1) {
        privateCommand[key] = provider.ConsumeBool();
    } else {
        privateCommand[key] = provider.ConsumeIntegral<int32_t>();
    }
    imc->ReceivePrivateCommand(privateCommand);
}

void TestRegisterCallbacks(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    imc->RegisterMsgHandler(nullptr);
    auto callback = [](uint32_t windowId, CursorInfo &cursorInfo) -> int32_t { return 0; };
    imc->RegisterWindowScaleCallbackHandler(std::move(callback));
    auto stylusCallback = []() -> int32_t { return 0; };
    imc->RegisterStylusActivationCallbackHandler(std::move(stylusCallback));
}

void TestTextInteraction(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    std::string text = provider.ConsumeRandomLengthString(256);
    imc->ExecTextInteraction(text);
    imc->OnExecTextInteraction(text);
}

void TestOnInputReady(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    sptr<InputMethodAgentStub> agentStub = new InputMethodAgentServiceImpl();
    BindImeInfo imeInfo;
    imeInfo.pid = provider.ConsumeIntegral<int64_t>();
    imc->OnInputReady(agentStub->AsObject(), imeInfo);
    bool isStopInactiveClient = provider.ConsumeBool();
    imc->OnInputStop(isStopInactiveClient);
    imc->OnImeMirrorStop(agentStub->AsObject());
}

void TestReset(sptr<InputMethodController> imc, FuzzedDataProvider &provider)
    __attribute__((no_sanitize("cfi")))
{
    sptr<OnTextChangedListener> textListener = new TextListener();
    if (textListener == nullptr) {
        return;
    }
    imc->Attach(textListener);
    imc->isBound_.store(true);
    imc->isEditable_.store(true);
    imc->DeactivateClient();
    imc->DiscardTypingText();
    imc->Reset();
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
    OHOS::TestGetCurrentInputMethodInfo(imc, provider);
    OHOS::TestInputType(imc, provider);
    OHOS::TestPreviewText(imc, provider);
    OHOS::TestPrivateCommand(imc, provider);
    OHOS::TestRegisterCallbacks(imc, provider);
    OHOS::TestTextInteraction(imc, provider);
    OHOS::TestOnInputReady(imc, provider);
    OHOS::TestReset(imc, provider);
    return 0;
}
