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

#include "datachanneltextedit_fuzzer.h"

#include <cstddef>
#include <cstdint>

#include "fuzzer/FuzzedDataProvider.h"
#include "global.h"
#include "input_data_channel_service_impl.h"
#include "input_method_agent_service_impl.h"
#include "message_parcel.h"

using namespace OHOS::MiscServices;
namespace OHOS {
constexpr size_t THRESHOLD = 10;

void FuzzInsertText(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    std::string text = provider.ConsumeRandomLengthString(256);
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->InsertText(text, msgId, mAgentStub->AsObject());
}

void FuzzDeleteForward(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t length = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->DeleteForward(length, msgId, mAgentStub->AsObject());
}

void FuzzDeleteBackward(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t length = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->DeleteBackward(length, msgId, mAgentStub->AsObject());
}

void FuzzGetTextBeforeCursor(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t number = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->GetTextBeforeCursor(number, msgId, mAgentStub->AsObject());
}

void FuzzGetTextAfterCursor(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t number = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->GetTextAfterCursor(number, msgId, mAgentStub->AsObject());
}

void FuzzSendFunctionKey(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t funcKey = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->SendFunctionKey(funcKey, msgId, mAgentStub->AsObject());
}

void FuzzMoveCursor(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t keyCode = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->MoveCursor(keyCode, msgId, mAgentStub->AsObject());
}

void FuzzSelectByRange(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t start = provider.ConsumeIntegral<int32_t>();
    int32_t end = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->SelectByRange(start, end, msgId, mAgentStub->AsObject());
}

void FuzzSelectByMovement(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t direction = provider.ConsumeIntegral<int32_t>();
    int32_t cursorMoveSkip = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->SelectByMovement(direction, cursorMoveSkip, msgId, mAgentStub->AsObject());
}

void FuzzHandleExtendAction(FuzzedDataProvider &provider)
{
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    sptr<InputMethodAgentStub> mAgentStub = new InputMethodAgentServiceImpl();
    int32_t action = provider.ConsumeIntegral<int32_t>();
    uint64_t msgId = provider.ConsumeIntegral<uint64_t>();
    channelStub->HandleExtendAction(action, msgId, mAgentStub->AsObject());
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzInsertText(provider);
    OHOS::FuzzDeleteForward(provider);
    OHOS::FuzzDeleteBackward(provider);
    OHOS::FuzzGetTextBeforeCursor(provider);
    OHOS::FuzzGetTextAfterCursor(provider);
    OHOS::FuzzSendFunctionKey(provider);
    OHOS::FuzzMoveCursor(provider);
    OHOS::FuzzSelectByRange(provider);
    OHOS::FuzzSelectByMovement(provider);
    OHOS::FuzzHandleExtendAction(provider);
    return 0;
}
