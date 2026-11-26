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

#include "pushtotalkconnection_fuzzer.h"

#include <cstdint>
#include <new>
#include <string>

#include "global.h"
#include "ipc_object_stub.h"
#include "message_parcel.h"
#include "push_to_talk_connection.h"

using namespace OHOS::MiscServices;
namespace OHOS {
namespace {
constexpr size_t MAX_STRING_LENGTH = 512;

class DialogReplyStub final : public IPCObjectStub {
public:
    explicit DialogReplyStub(int32_t dialogResult)
        : IPCObjectStub(u"OHOS.MiscServices.PttDialogReply"), dialogResult_(dialogResult)
    {
    }

    int SendRequest(uint32_t, MessageParcel &, MessageParcel &reply, MessageOption &) override
    {
        return reply.WriteInt32(dialogResult_) ? ErrorCode::NO_ERROR : ErrorCode::ERROR_NULL_POINTER;
    }

private:
    const int32_t dialogResult_;
};
} // namespace

void FuzzPushToTalkConnection(FuzzedDataProvider &provider)
{
    const int32_t dialogResult = provider.ConsumeIntegral<int32_t>();
    std::string bundleName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    if (bundleName.empty()) {
        bundleName = "com.test.ptt";
    }
    const std::string abilityName = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    const std::string paramStr = provider.ConsumeRandomLengthString(MAX_STRING_LENGTH);
    const sptr<IRemoteObject> emptyReply = new (std::nothrow) IPCObjectStub(u"OHOS.MiscServices.PttEmptyReply");
    const sptr<IRemoteObject> validReply = new (std::nothrow) DialogReplyStub(dialogResult);
    if (emptyReply == nullptr || validReply == nullptr) {
        return;
    }

    PushToTalkConnection connection(bundleName, abilityName, paramStr);
    AppExecFwk::ElementName element;
    connection.OnAbilityConnectDone(element, nullptr, ErrorCode::ERROR_NULL_POINTER);
    connection.OnAbilityConnectDone(element, emptyReply, ErrorCode::NO_ERROR);
    connection.OnAbilityConnectDone(element, validReply, ErrorCode::NO_ERROR);
    connection.OnAbilityDisconnectDone(element, ErrorCode::NO_ERROR);

    PushToTalkConnection emptyConnection;
    emptyConnection.OnAbilityConnectDone(element, validReply, ErrorCode::NO_ERROR);
    emptyConnection.OnAbilityDisconnectDone(element, ErrorCode::NO_ERROR);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzPushToTalkConnection(provider);
    return 0;
}
