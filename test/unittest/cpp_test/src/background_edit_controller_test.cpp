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

#include <gtest/gtest.h>
#include <chrono>
#include <thread>

#include "input_client_info.h"
#include "input_client_service_impl.h"
#include "input_method_agent_service_impl.h"
#include "input_method_controller.h"
#include "tdd_util.h"
#include "text_listener.h"

using namespace testing::ext;
namespace OHOS::MiscServices {
constexpr uint32_t TEST_WINDOW_ID = 100;

class BackgroundEditControllerTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        TddUtil::StorageSelfTokenID();
        TddUtil::SetTestTokenID(TddUtil::AllocTestTokenID(true, "ohos.inputMethod.test"));
    }
    static void TearDownTestCase(void) { TddUtil::RestoreSelfTokenID(); }
    void SetUp() override {}
    void TearDown() override {}
};

HWTEST_F(BackgroundEditControllerTest, DetachBackground_NotifyTrue_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->DetachBackground(true);
    EXPECT_FALSE(controller->isBound_.load());
    EXPECT_FALSE(controller->isEditable_.load());
}

HWTEST_F(BackgroundEditControllerTest, DetachBackground_NotifyFalse_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->isBound_.store(true);
    controller->isEditable_.store(true);
    controller->DetachBackground(false);
    EXPECT_FALSE(controller->isBound_.load());
    EXPECT_FALSE(controller->isEditable_.load());
}

HWTEST_F(BackgroundEditControllerTest, NotifyAttachReady_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->attachReady_.store(false);
    controller->NotifyAttachReady();
    EXPECT_TRUE(controller->attachReady_.load());
}

HWTEST_F(BackgroundEditControllerTest, WaitForAttachReady_AlreadyReady_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->NotifyAttachReady();
    controller->WaitForAttachReady();
    EXPECT_FALSE(controller->attachReady_.load());
}

HWTEST_F(BackgroundEditControllerTest, WaitForAttachReady_Timeout_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->attachReady_.store(false);
    auto start = std::chrono::steady_clock::now();
    controller->WaitForAttachReady();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start);
    EXPECT_GE(elapsed.count(), controller->ATTACH_TIMEOUT_MS - 10);
    EXPECT_FALSE(controller->attachReady_.load());
}

HWTEST_F(BackgroundEditControllerTest, TriggerAttachIfNeeded_NotBound_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->isBound_.store(false);
    controller->TriggerAttachIfNeeded();
    EXPECT_FALSE(controller->isBound_.load());
}

HWTEST_F(BackgroundEditControllerTest, TriggerAttachIfNeeded_AgentNotNull_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->ClearAgentInfo();
    controller->isBound_.store(true);
    controller->clientInfo_.state = ClientState::ACTIVE;
    sptr<IInputMethodAgent> agent = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(agent, nullptr);
    controller->SetAgent(agent->AsObject(), "");
    EXPECT_EQ(controller->agentInfoList_.size(), 1u);
    controller->TriggerAttachIfNeeded();
    EXPECT_TRUE(controller->isBound_.load());
    EXPECT_EQ(controller->agentInfoList_.size(), 1u);
    controller->ClearAgentInfo();
    controller->isBound_.store(false);
    controller->clientInfo_.state = ClientState::INACTIVE;
}

HWTEST_F(BackgroundEditControllerTest, TriggerAttachIfNeeded_NoProxy_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->ClearAgentInfo();
    controller->isBound_.store(true);
    controller->clientInfo_.state = ClientState::ACTIVE;
    controller->TriggerAttachIfNeeded();
    EXPECT_TRUE(controller->isBound_.load());
    controller->isBound_.store(false);
    controller->clientInfo_.state = ClientState::INACTIVE;
}

HWTEST_F(BackgroundEditControllerTest, InjectText_NoProxy_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    auto ret = controller->InjectText(TEST_WINDOW_ID, "test");
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundEditControllerTest, TriggerAttach_NoListener_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->attachReady_.store(false);
    controller->TriggerAttach();
    EXPECT_FALSE(controller->isBound_.load());
}

HWTEST_F(BackgroundEditControllerTest, TriggerAttach_WithListener_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    sptr<OnTextChangedListener> listener = new TextListener();
    TextConfig config{};
    AttachOptions options;
    controller->PrepareAttach(listener, options, config, ClientType::INNER_KIT);
    controller->attachReady_.store(false);
    controller->TriggerAttach();
    EXPECT_FALSE(controller->isBound_.load());
}

HWTEST_F(BackgroundEditControllerTest, DetachBackground_SendKeyboardStatus_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->isBound_.store(true);
    controller->isEditable_.store(true);
    controller->DetachBackground(true);
    EXPECT_FALSE(controller->isBound_.load());
    EXPECT_FALSE(controller->isEditable_.load());
}

HWTEST_F(BackgroundEditControllerTest, DetachBackground_NoKeyboardStatus_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    controller->isBound_.store(true);
    controller->isEditable_.store(true);
    controller->DetachBackground(false);
    EXPECT_FALSE(controller->isBound_.load());
    EXPECT_FALSE(controller->isEditable_.load());
}

HWTEST_F(BackgroundEditControllerTest, PrepareAttach_IsTriggerByImsa_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    sptr<OnTextChangedListener> listener = new TextListener();
    TextConfig config{};
    AttachOptions options;
    options.isTriggerByImsa = true;
    controller->PrepareAttach(listener, options, config, ClientType::INNER_KIT);
    EXPECT_TRUE(controller->clientInfo_.isNotifyInputStart);
    EXPECT_TRUE(controller->clientInfo_.isTriggerAttachByImsa);
}

HWTEST_F(BackgroundEditControllerTest, SetInputReady_EmptyAgents_001, TestSize.Level0)
{
    auto controller = InputMethodController::GetInstance();
    ASSERT_NE(controller, nullptr);
    std::vector<sptr<IRemoteObject>> emptyAgents;
    std::vector<BindImeInfo> emptyImeInfos;
    controller->SetInputReady(emptyAgents, emptyImeInfos);
    SUCCEED();
}

HWTEST_F(BackgroundEditControllerTest, InputClientServiceImpl_TriggerAttach_001, TestSize.Level0)
{
    auto clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = clientStub->TriggerAttach();
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BackgroundEditControllerTest, InputClientServiceImpl_DetachBackground_True_001, TestSize.Level0)
{
    auto clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = clientStub->DetachBackground(true);
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BackgroundEditControllerTest, InputClientServiceImpl_DetachBackground_False_001, TestSize.Level0)
{
    auto clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = clientStub->DetachBackground(false);
    EXPECT_EQ(ret, ERR_OK);
}

HWTEST_F(BackgroundEditControllerTest, InputClientInfoInner_ParcelRoundTrip_IsTriggerAttachByImsa_001, TestSize.Level0)
{
    InputClientInfoInner original;
    original.isTriggerAttachByImsa = true;
    Parcel parcel;
    ASSERT_TRUE(original.Marshalling(parcel));
    parcel.RewindRead(0);
    InputClientInfoInner *result = InputClientInfoInner::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->isTriggerAttachByImsa, true);
    delete result;
}

HWTEST_F(BackgroundEditControllerTest, InputClientInfoInner_ParcelRoundTrip_IsTriggerAttachByImsa_False_001,
    TestSize.Level0)
{
    InputClientInfoInner original;
    original.isTriggerAttachByImsa = false;
    Parcel parcel;
    ASSERT_TRUE(original.Marshalling(parcel));
    parcel.RewindRead(0);
    InputClientInfoInner *result = InputClientInfoInner::Unmarshalling(parcel);
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->isTriggerAttachByImsa, false);
    delete result;
}
} // namespace OHOS::MiscServices
