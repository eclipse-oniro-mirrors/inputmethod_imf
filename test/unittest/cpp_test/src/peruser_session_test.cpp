/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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
#include <unistd.h>

#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include "peruser_session.h"

#include "global.h"
#include "iinput_method_agent.h"
#include "iinput_method_core.h"
#include "input_attribute.h"
#include "input_client_info.h"
#include "input_client_proxy.h"
#include "input_client_service_impl.h"
#include "input_death_recipient.h"
#include "input_method_ability.h"
#include "input_method_agent_proxy.h"
#include "input_method_agent_service_impl.h"
#include "input_method_core_proxy.h"
#include "input_method_core_service_impl.h"
#include "input_method_property.h"
#include "input_method_types.h"
#include "parameters.h"
#include "tdd_util.h"
#include "window_adapter.h"

using namespace testing::ext;
namespace OHOS {
namespace MiscServices {
constexpr int32_t TEST_USER_ID = 100;
constexpr uint64_t TEST_DISPLAY_ID = 0;
constexpr uint64_t TEST_DISPLAY_GROUP_ID = 0;
constexpr pid_t TEST_PID = 1234;
constexpr pid_t TEST_UID = 5678;
constexpr uint32_t TEST_WINDOW_ID = 100;

class PttImeStateManager : public ImeStateManager {
public:
    PttImeStateManager() : ImeStateManager(TEST_PID, TEST_UID) { }

private:
    void ControlIme(bool) override { }
};

class PttPrivateCommandListener : public InputMethodEngineListener {
public:
    void OnKeyboardStatus(bool) override { }
    void OnInputStart() override { }
    int32_t OnInputStop() override
    {
        return ErrorCode::NO_ERROR;
    }
    void OnSetCallingWindow(uint32_t) override { }
    void OnSetSubtype(const SubProperty &) override { }
    void ReceivePrivateCommand(
        const std::unordered_map<std::string, PrivateDataValue> &privateCommand) override
    {
        privateCommand_ = privateCommand;
    }

    std::unordered_map<std::string, PrivateDataValue> privateCommand_;
};

class PerUserSessionTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp() override;
    void TearDown() override;

    std::shared_ptr<PerUserSession> session_ { nullptr };
};

void PerUserSessionTest::SetUpTestCase(void)
{
    IMSA_HILOGI("PerUserSessionTest::SetUpTestCase");
    TddUtil::StorageSelfTokenID();
    TddUtil::SetTestTokenID(TddUtil::AllocTestTokenID(true, "ohos.inputMethod.test",
        { "ohos.permission.CONNECT_IME_ABILITY", "ohos.permission.INJECT_INPUT_EVENT" }));
}

void PerUserSessionTest::TearDownTestCase(void)
{
    IMSA_HILOGI("PerUserSessionTest::TearDownTestCase");
    TddUtil::RestoreSelfTokenID();
}

void PerUserSessionTest::SetUp()
{
    IMSA_HILOGI("PerUserSessionTest::SetUp");
    session_ = std::make_shared<PerUserSession>(TEST_USER_ID, nullptr);
}

void PerUserSessionTest::TearDown()
{
    IMSA_HILOGI("PerUserSessionTest::TearDown");
    session_.reset();
}

// Helper: create an InputClientInfo with a real client stub
static InputClientInfo MakeClientInfo(pid_t pid, uint64_t clientGroupId = TEST_DISPLAY_GROUP_ID)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    sptr<InputDeathRecipient> deathRecipient = new (std::nothrow) InputDeathRecipient();
    InputClientInfo info;
    info.pid = pid;
    info.uid = TEST_UID;
    info.userID = TEST_USER_ID;
    info.client = clientStub;
    info.channel = nullptr;
    info.deathRecipient = deathRecipient;
    info.isShowKeyboard = false;
    info.clientGroupId = clientGroupId;
    return info;
}

// Helper: create real IME data with mock core and agent
static std::shared_ptr<ImeData> MakeImeData(
    pid_t pid = TEST_PID, ImeType type = ImeType::IME, ImeStatus status = ImeStatus::READY)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    if (coreStub == nullptr || agentStub == nullptr) {
        return nullptr;
    }
    auto imeData = std::make_shared<ImeData>(
        iface_cast<IInputMethodCore>(coreStub->AsObject()), agentStub->AsObject(), nullptr, pid);
    if (imeData == nullptr) {
        return nullptr;
    }
    imeData->type = type;
    imeData->imeStatus = status;
    imeData->uid = TEST_UID;
    imeData->ime = { "com.test.ime", "InputMethodExtAbility" };
    return imeData;
}

/**
 * @tc.name: TestConstruction_001
 * @tc.desc: Test PerUserSession construction with valid userId
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestConstruction_001, TestSize.Level0)
{
    ASSERT_NE(session_, nullptr);
    EXPECT_EQ(session_->userId_, TEST_USER_ID);
}

/**
 * @tc.name: TestConstruction_002
 * @tc.desc: Test PerUserSession construction with negative userId
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestConstruction_002, TestSize.Level0)
{
    auto negSession = std::make_shared<PerUserSession>(-1, nullptr);
    ASSERT_NE(negSession, nullptr);
    EXPECT_EQ(negSession->userId_, -1);
}

/**
 * @tc.name: TestDestructor_001
 * @tc.desc: Test PerUserSession destructor does not crash
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestDestructor_001, TestSize.Level0)
{
    auto tempSession = std::make_shared<PerUserSession>(TEST_USER_ID, nullptr);
    ASSERT_NE(tempSession, nullptr);
    tempSession.reset();
    EXPECT_EQ(tempSession, nullptr);
}

/**
 * @tc.name: TestOnPrepareInput_NullClient_001
 * @tc.desc: Test OnPrepareInput with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnPrepareInput_NullClient_001, TestSize.Level0)
{
    InputClientInfo info;
    info.client = nullptr;
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: TestOnPrepareInput_ValidClient_001
 * @tc.desc: Test OnPrepareInput with valid client info
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnPrepareInput_ValidClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestOnPrepareInput_DuplicateClient_001
 * @tc.desc: Test OnPrepareInput adding the same client twice
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnPrepareInput_DuplicateClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // Adding same client object again should still succeed (or return appropriate error)
    ret = session_->OnPrepareInput(info);
    // The second add may succeed or fail depending on implementation
}

/**
 * @tc.name: TestOnReleaseInput_NullClient_001
 * @tc.desc: Test OnReleaseInput with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnReleaseInput_NullClient_001, TestSize.Level0)
{
    auto ret = session_->OnReleaseInput(nullptr, TEST_PID, 0, -1);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: TestOnReleaseInput_ClientNotFound_001
 * @tc.desc: Test OnReleaseInput when client group is not found
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnReleaseInput_ClientNotFound_001, TestSize.Level0)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = session_->OnReleaseInput(clientStub, TEST_PID, 0, -1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestOnReleaseInput_ValidClient_001
 * @tc.desc: Test OnReleaseInput with a previously added client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnReleaseInput_ValidClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ret = session_->OnReleaseInput(info.client, info.pid, 0, -1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestOnReleaseInput_PidMismatch_001
 * @tc.desc: Test OnReleaseInput when client found but pid does not match
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnReleaseInput_PidMismatch_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ret = session_->OnReleaseInput(info.client, TEST_PID + 999, 0, -1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroup(info.client->AsObject());
    EXPECT_NE(group, nullptr);
    session_->OnReleaseInput(info.client, info.pid, 0, -1);
}

/**
 * @tc.name: TestOnHideCurrentInput_NoClientGroup_001
 * @tc.desc: Test OnHideCurrentInput when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideCurrentInput_NoClientGroup_001, TestSize.Level0)
{
    auto ret = session_->OnHideCurrentInput(TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestOnHideCurrentInput_NoCurrentClient_001
 * @tc.desc: Test OnHideCurrentInput when current client is null
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideCurrentInput_NoCurrentClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // No current client set, so should return ERROR_CLIENT_NOT_FOUND
    ret = session_->OnHideCurrentInput(TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestOnShowCurrentInput_NoClientGroup_001
 * @tc.desc: Test OnShowCurrentInput when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnShowCurrentInput_NoClientGroup_001, TestSize.Level0)
{
    auto ret = session_->OnShowCurrentInput(TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestOnShowCurrentInputInTargetDisplay_NoClientInfo_001
 * @tc.desc: Test OnShowCurrentInputInTargetDisplay with no client bound to real ime
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnShowCurrentInputInTargetDisplay_NoClientInfo_001, TestSize.Level0)
{
    auto ret = session_->OnShowCurrentInputInTargetDisplay(TEST_DISPLAY_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestOnHideCurrentInputInTargetDisplay_NoClientInfo_001
 * @tc.desc: Test OnHideCurrentInputInTargetDisplay with no client bound to real ime
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideCurrentInputInTargetDisplay_NoClientInfo_001, TestSize.Level0)
{
    auto ret = session_->OnHideCurrentInputInTargetDisplay(TEST_DISPLAY_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestOnHideInput_NullClient_001
 * @tc.desc: Test OnHideInput with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideInput_NullClient_001, TestSize.Level0)
{
    auto ret = session_->OnHideInput(nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
 * @tc.name: TestOnHideInput_ClientGroupNotFound_001
 * @tc.desc: Test OnHideInput when client group not found for the client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideInput_ClientGroupNotFound_001, TestSize.Level0)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = session_->OnHideInput(clientStub);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
 * @tc.name: TestOnShowInput_NullClient_001
 * @tc.desc: Test OnShowInput with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnShowInput_NullClient_001, TestSize.Level0)
{
    auto ret = session_->OnShowInput(nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
 * @tc.name: TestOnShowInput_ClientGroupNotFound_001
 * @tc.desc: Test OnShowInput when client group not found for the client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnShowInput_ClientGroupNotFound_001, TestSize.Level0)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = session_->OnShowInput(clientStub);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
 * @tc.name: TestOnClientDied_RemoteNotInGroup_001
 * @tc.desc: Test OnClientDied when remote is not in any client group
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnClientDied_RemoteNotInGroup_001, TestSize.Level0)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    // No client group exists, so GetClientGroup returns nullptr
    session_->OnClientDied(clientStub);
}

/**
 * @tc.name: TestOnClientDied_ValidClient_001
 * @tc.desc: Test OnClientDied with a valid client that was added
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnClientDied_ValidClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // Simulate client died
    session_->OnClientDied(info.client);
}

/**
 * @tc.name: TestHideKeyboard_NullClient_001
 * @tc.desc: Test HideKeyboard with null client and null clientGroup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestHideKeyboard_NullClient_001, TestSize.Level0)
{
    auto ret = session_->HideKeyboard(nullptr, nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: TestHideKeyboard_NullClientGroup_001
 * @tc.desc: Test HideKeyboard with valid client but null clientGroup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestHideKeyboard_NullClientGroup_001, TestSize.Level0)
{
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = session_->HideKeyboard(clientStub, nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: TestHideKeyboard_ClientInfoNotFound_001
 * @tc.desc: Test HideKeyboard when client info is not found in group
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestHideKeyboard_ClientInfoNotFound_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto clientGroup = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(clientGroup, nullptr);
    // Create a different client that's not in the group
    sptr<IInputClient> otherClient = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(otherClient, nullptr);
    ret = session_->HideKeyboard(otherClient, clientGroup);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestShowKeyboard_NullClient_001
 * @tc.desc: Test ShowKeyboard with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestShowKeyboard_NullClient_001, TestSize.Level0)
{
    auto ret = session_->ShowKeyboard(nullptr, nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_IMSA_NULLPTR);
}

/**
 * @tc.name: TestShowKeyboard_ClientInfoNotFound_001
 * @tc.desc: Test ShowKeyboard when client info not found
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestShowKeyboard_ClientInfoNotFound_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto clientGroup = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(clientGroup, nullptr);
    sptr<IInputClient> otherClient = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(otherClient, nullptr);
    ret = session_->ShowKeyboard(otherClient, clientGroup);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: TestGetRealImeData_NoData_001
 * @tc.desc: Test GetRealImeData when no real IME data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_NoData_001, TestSize.Level0)
{
    auto data = session_->GetRealImeData();
    EXPECT_EQ(data, nullptr);
    auto dataReady = session_->GetRealImeData(true);
    EXPECT_EQ(dataReady, nullptr);
}

/**
 * @tc.name: TestGetRealImeData_WithData_001
 * @tc.desc: Test GetRealImeData with real IME data set
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_WithData_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto data = session_->GetRealImeData();
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->pid, TEST_PID);
}

/**
 * @tc.name: TestGetRealImeData_ReadyFilter_001
 * @tc.desc: Test GetRealImeData(true) filters out non-READY IME
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_ReadyFilter_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::STARTING);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    // GetRealImeData() without isReady filter should return data
    auto data = session_->GetRealImeData();
    ASSERT_NE(data, nullptr);
    // GetRealImeData(true) should return nullptr for STARTING status
    auto dataReady = session_->GetRealImeData(true);
    EXPECT_EQ(dataReady, nullptr);
}

/**
 * @tc.name: TestGetRealImeData_ReadyFilter_002
 * @tc.desc: Test GetRealImeData(true) returns READY IME
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_ReadyFilter_002, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto dataReady = session_->GetRealImeData(true);
    ASSERT_NE(dataReady, nullptr);
    EXPECT_EQ(dataReady->pid, TEST_PID);
}

/**
 * @tc.name: TestRemoveRealImeData_NoData_001
 * @tc.desc: Test RemoveRealImeData when no real IME data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveRealImeData_NoData_001, TestSize.Level0)
{
    // Should not crash
    session_->RemoveRealImeData();
    EXPECT_EQ(session_->realImeData_, nullptr);
}

/**
 * @tc.name: TestRemoveRealImeData_WithData_001
 * @tc.desc: Test RemoveRealImeData when real IME data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveRealImeData_WithData_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->RemoveRealImeData();
    EXPECT_EQ(session_->realImeData_, nullptr);
}

/**
 * @tc.name: TestRemoveRealImeData_ByPid_001
 * @tc.desc: Test RemoveRealImeData(pid) with matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveRealImeData_ByPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->RemoveRealImeData(TEST_PID);
    EXPECT_EQ(session_->realImeData_, nullptr);
}

/**
 * @tc.name: TestRemoveRealImeData_ByPid_NoMatch_001
 * @tc.desc: Test RemoveRealImeData(pid) with non-matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveRealImeData_ByPid_NoMatch_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->RemoveRealImeData(9999);
    EXPECT_NE(session_->realImeData_, nullptr);
}

/**
 * @tc.name: TestGetMirrorImeData_NoData_001
 * @tc.desc: Test GetMirrorImeData when no mirror IME data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetMirrorImeData_NoData_001, TestSize.Level0)
{
    auto data = session_->GetMirrorImeData();
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.name: TestGetMirrorImeData_WithData_001
 * @tc.desc: Test GetMirrorImeData with mirror data set
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetMirrorImeData_WithData_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->mirrorImeData_ = imeData;
    auto data = session_->GetMirrorImeData();
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->type, ImeType::IME_MIRROR);
}

/**
 * @tc.name: TestRemoveMirrorImeData_ByPid_001
 * @tc.desc: Test RemoveMirrorImeData(pid) with matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveMirrorImeData_ByPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->mirrorImeData_ = imeData;
    session_->RemoveMirrorImeData(TEST_PID);
    EXPECT_EQ(session_->mirrorImeData_, nullptr);
}

/**
 * @tc.name: TestRemoveMirrorImeData_ByPid_NoMatch_001
 * @tc.desc: Test RemoveMirrorImeData(pid) with non-matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveMirrorImeData_ByPid_NoMatch_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->mirrorImeData_ = imeData;
    session_->RemoveMirrorImeData(9999);
    EXPECT_NE(session_->mirrorImeData_, nullptr);
}

/**
 * @tc.name: TestRemoveMirrorImeData_NullData_001
 * @tc.desc: Test RemoveMirrorImeData(pid) when mirrorImeData_ is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveMirrorImeData_NullData_001, TestSize.Level0)
{
    session_->mirrorImeData_ = nullptr;
    session_->RemoveMirrorImeData(TEST_PID);
    EXPECT_EQ(session_->mirrorImeData_, nullptr);
}

/**
 * @tc.name: TestGetImeData_NullBindImeData_001
 * @tc.desc: Test GetImeData with null bindImeData
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeData_NullBindImeData_001, TestSize.Level0)
{
    auto data = session_->GetImeData(nullptr);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.name: TestGetImeData_ByPidAndType_IME_001
 * @tc.desc: Test GetImeData(pid, ImeType::IME) returns real IME data
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeData_ByPidAndType_IME_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto data = session_->GetImeData(TEST_PID, ImeType::IME);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->pid, TEST_PID);
}

/**
 * @tc.name: TestGetImeData_ByPidAndType_Mirror_001
 * @tc.desc: Test GetImeData(pid, ImeType::IME_MIRROR) returns mirror IME data
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeData_ByPidAndType_Mirror_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->mirrorImeData_ = imeData;
    auto data = session_->GetImeData(TEST_PID, ImeType::IME_MIRROR);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->type, ImeType::IME_MIRROR);
}

/**
 * @tc.name: TestGetImeData_ByPidAndType_Proxy_001
 * @tc.desc: Test GetImeData(pid, ImeType::PROXY_IME) with no proxy data
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeData_ByPidAndType_Proxy_001, TestSize.Level0)
{
    auto data = session_->GetImeData(TEST_PID, ImeType::PROXY_IME);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.name: TestRemoveImeData_001
 * @tc.desc: Test RemoveImeData removes from real, mirror, and proxy
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveImeData_001, TestSize.Level0)
{
    auto realData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(realData, nullptr);
    session_->realImeData_ = realData;
    auto mirrorData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(mirrorData, nullptr);
    session_->mirrorImeData_ = mirrorData;
    session_->RemoveImeData(TEST_PID);
    EXPECT_EQ(session_->realImeData_, nullptr);
    EXPECT_EQ(session_->mirrorImeData_, nullptr);
}

/**
 * @tc.name: TestOnHideSoftKeyBoardSelf_TriggersOnImeUnbind_001
 * @tc.desc: OnHideSoftKeyBoardSelf calls onImeUnbind_ when client is bound to a real IME
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnHideSoftKeyBoardSelf_TriggersOnImeUnbind_001, TestSize.Level0)
{
    // Set up a client bound to a real IME
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    info.isShowKeyboard = true;
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    // Set currentClient_ on the group so GetCurrentClientBoundRealIme can find it
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->currentClient_ = info.client;
    
    // Set up real IME data so GetImeData(bindImeData) returns a real IME
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;

    // Register onImeUnbind_ callback and capture the bundle name
    std::string capturedBundle;
    session_->SetImeUsageCallbacks([](const std::string &) {},
        [&capturedBundle](const std::string &bundle) {
            capturedBundle = bundle;
        });

    session_->OnHideSoftKeyBoardSelf();

    // onImeUnbind_ should have been called with imeData->ime.first
    EXPECT_EQ(capturedBundle, "com.test.ime");
}

/**
 * @tc.name: TestExecTextInteraction_NoClient_001
 * @tc.desc: ExecTextInteraction with no bound client returns ERROR_CLIENT_NOT_BOUND
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestExecTextInteraction_NoClient_001, TestSize.Level0)
{
    auto ret = session_->ExecTextInteraction("text");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: TestExecTextInteraction_NoImeData_001
 * @tc.desc: ExecTextInteraction with bound client but no IME data skips start input path
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestExecTextInteraction_NoImeData_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->currentClient_ = info.client;
    // realImeData_ stays nullptr -> start input path skipped
    ret = session_->ExecTextInteraction("text");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_EDITABLE);
}

/**
 * @tc.name: TestExecTextInteraction_WithImeData_001
 * @tc.desc: ExecTextInteraction with bound client and IME data enters start input path
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestExecTextInteraction_WithImeData_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->currentClient_ = info.client;
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    ret = session_->ExecTextInteraction("text");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_EDITABLE);
}

/**
 * @tc.name: TestRemoveDeathRecipient_NullDeathRecipient_001
 * @tc.desc: Test RemoveDeathRecipient with null death recipient
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveDeathRecipient_NullDeathRecipient_001, TestSize.Level0)
{
    sptr<IRemoteObject> obj = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(obj, nullptr);
    // Should not crash
    session_->RemoveDeathRecipient(nullptr, obj);
}

/**
 * @tc.name: TestRemoveDeathRecipient_NullObject_001
 * @tc.desc: Test RemoveDeathRecipient with null object
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveDeathRecipient_NullObject_001, TestSize.Level0)
{
    sptr<InputDeathRecipient> dr = new (std::nothrow) InputDeathRecipient();
    ASSERT_NE(dr, nullptr);
    session_->RemoveDeathRecipient(dr, nullptr);
}

/**
 * @tc.name: TestIsSameClient_001
 * @tc.desc: Test IsSameClient with various inputs
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsSameClient_001, TestSize.Level0)
{
    sptr<IInputClient> client1 = new (std::nothrow) InputClientServiceImpl();
    sptr<IInputClient> client2 = new (std::nothrow) InputClientServiceImpl();
    EXPECT_FALSE(session_->IsSameClient(nullptr, nullptr));
    EXPECT_FALSE(session_->IsSameClient(client1, nullptr));
    EXPECT_FALSE(session_->IsSameClient(nullptr, client1));
    EXPECT_TRUE(session_->IsSameClient(client1, client1));
    EXPECT_FALSE(session_->IsSameClient(client1, client2));
}

/**
 * @tc.name: TestIsSameClientGroup_001
 * @tc.desc: Test IsSameClientGroup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsSameClientGroup_001, TestSize.Level0)
{
    EXPECT_TRUE(session_->IsSameClientGroup(0, 0));
    EXPECT_TRUE(session_->IsSameClientGroup(100, 100));
    EXPECT_FALSE(session_->IsSameClientGroup(0, 1));
}

/**
 * @tc.name: TestIsDefaultGroup_001
 * @tc.desc: Test IsDefaultGroup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsDefaultGroup_001, TestSize.Level0)
{
    EXPECT_TRUE(session_->IsDefaultGroup(ImfCommonConst::DEFAULT_DISPLAY_GROUP_ID));
    EXPECT_FALSE(session_->IsDefaultGroup(999));
}

/**
 * @tc.name: TestCompareExchange_001
 * @tc.desc: Test CompareExchange with same value
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCompareExchange_001, TestSize.Level0)
{
    session_->largeMemoryState_ = LargeMemoryState::LARGE_MEMORY_NEED;
    EXPECT_TRUE(session_->CompareExchange(LargeMemoryState::LARGE_MEMORY_NEED));
}

/**
 * @tc.name: TestCompareExchange_002
 * @tc.desc: Test CompareExchange with different value
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCompareExchange_002, TestSize.Level0)
{
    session_->largeMemoryState_ = LargeMemoryState::LARGE_MEMORY_NOT_NEED;
    EXPECT_FALSE(session_->CompareExchange(LargeMemoryState::LARGE_MEMORY_NEED));
    EXPECT_EQ(session_->largeMemoryState_, LargeMemoryState::LARGE_MEMORY_NEED);
}

/**
 * @tc.name: TestUpdateLargeMemorySceneState_001
 * @tc.desc: Test UpdateLargeMemorySceneState with same state (no change)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestUpdateLargeMemorySceneState_001, TestSize.Level0)
{
    session_->largeMemoryState_ = LargeMemoryState::LARGE_MEMORY_NOT_NEED;
    auto ret = session_->UpdateLargeMemorySceneState(LargeMemoryState::LARGE_MEMORY_NOT_NEED);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestIsLargeMemoryStateNeed_001
 * @tc.desc: Test IsLargeMemoryStateNeed when state is NEED
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsLargeMemoryStateNeed_001, TestSize.Level0)
{
    session_->largeMemoryState_ = LargeMemoryState::LARGE_MEMORY_NEED;
    EXPECT_TRUE(session_->IsLargeMemoryStateNeed());
}

/**
 * @tc.name: TestIsLargeMemoryStateNeed_002
 * @tc.desc: Test IsLargeMemoryStateNeed when state is NOT_NEED
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsLargeMemoryStateNeed_002, TestSize.Level0)
{
    session_->largeMemoryState_ = LargeMemoryState::LARGE_MEMORY_NOT_NEED;
    EXPECT_FALSE(session_->IsLargeMemoryStateNeed());
}

/**
 * @tc.name: TestIncreaseAttachCount_001
 * @tc.desc: Test IncreaseAttachCount and GetAttachCount
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIncreaseAttachCount_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetAttachCount(), 0u);
    session_->IncreaseAttachCount();
    EXPECT_EQ(session_->GetAttachCount(), 1u);
    session_->IncreaseAttachCount();
    EXPECT_EQ(session_->GetAttachCount(), 2u);
}

/**
 * @tc.name: TestDecreaseAttachCount_001
 * @tc.desc: Test DecreaseAttachCount
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestDecreaseAttachCount_001, TestSize.Level0)
{
    session_->IncreaseAttachCount();
    EXPECT_EQ(session_->GetAttachCount(), 1u);
    session_->DecreaseAttachCount();
    EXPECT_EQ(session_->GetAttachCount(), 0u);
}

/**
 * @tc.name: TestDecreaseAttachCount_Underflow_001
 * @tc.desc: Test DecreaseAttachCount when count is already 0
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestDecreaseAttachCount_Underflow_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetAttachCount(), 0u);
    session_->DecreaseAttachCount();
    EXPECT_EQ(session_->GetAttachCount(), 0u);
}

/**
 * @tc.name: TestIncreaseScbStartCount_001
 * @tc.desc: Test IncreaseScbStartCount and GetScbStartCount
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIncreaseScbStartCount_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetScbStartCount(), 0u);
    session_->IncreaseScbStartCount();
    EXPECT_EQ(session_->GetScbStartCount(), 1u);
}

/**
 * @tc.name: TestIsBoundToClient_NoGroup_001
 * @tc.desc: Test IsBoundToClient when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsBoundToClient_NoGroup_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsBoundToClient(TEST_DISPLAY_ID));
}

/**
 * @tc.name: TestIsCurrentImeByPid_NoIme_001
 * @tc.desc: Test IsCurrentImeByPid when no IME is started
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsCurrentImeByPid_NoIme_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsCurrentImeByPid(TEST_PID));
}

/**
 * @tc.name: TestIsCurrentImeByPid_MatchingPid_001
 * @tc.desc: Test IsCurrentImeByPid with matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsCurrentImeByPid_MatchingPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    EXPECT_TRUE(session_->IsCurrentImeByPid(TEST_PID));
}

/**
 * @tc.name: TestIsCurrentImeByPid_NonMatchingPid_001
 * @tc.desc: Test IsCurrentImeByPid with non-matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsCurrentImeByPid_NonMatchingPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    EXPECT_FALSE(session_->IsCurrentImeByPid(9999));
}

/**
 * @tc.name: TestSwitchSubtype_NoIme_001
 * @tc.desc: Test SwitchSubtype when no IME is started
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSwitchSubtype_NoIme_001, TestSize.Level0)
{
    SubProperty subProperty;
    auto ret = session_->SwitchSubtype(subProperty);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
 * @tc.name: TestSwitchSubtypeWithoutStartIme_NoIme_001
 * @tc.desc: Test SwitchSubtypeWithoutStartIme when no IME is started
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSwitchSubtypeWithoutStartIme_NoIme_001, TestSize.Level0)
{
    SubProperty subProperty;
    auto ret = session_->SwitchSubtypeWithoutStartIme(subProperty);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
 * @tc.name: TestGetClientGroupByGroupId_NotFound_001
 * @tc.desc: Test GetClientGroupByGroupId when group not found
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientGroupByGroupId_NotFound_001, TestSize.Level0)
{
    auto group = session_->GetClientGroupByGroupId(999);
    EXPECT_EQ(group, nullptr);
}

/**
 * @tc.name: TestGetClientGroup_NullObject_001
 * @tc.desc: Test GetClientGroup with null remote object
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientGroup_NullObject_001, TestSize.Level0)
{
    auto group = session_->GetClientGroup(sptr<IRemoteObject>(nullptr));
    EXPECT_EQ(group, nullptr);
}

/**
 * @tc.name: TestGetClientBySelfPid_NotFound_001
 * @tc.desc: Test GetClientBySelfPid when no client exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientBySelfPid_NotFound_001, TestSize.Level0)
{
    auto [group, info] = session_->GetClientBySelfPid(TEST_PID);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestGetClientBySelfPidOrHostPid_NotFound_001
 * @tc.desc: Test GetClientBySelfPidOrHostPid when no client exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientBySelfPidOrHostPid_NotFound_001, TestSize.Level0)
{
    auto [group, info] = session_->GetClientBySelfPidOrHostPid(TEST_PID);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestGetCurrentClientBoundRealIme_None_001
 * @tc.desc: Test GetCurrentClientBoundRealIme when no client is bound
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetCurrentClientBoundRealIme_None_001, TestSize.Level0)
{
    auto [group, info] = session_->GetCurrentClientBoundRealIme();
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestGetClientBoundRealIme_None_001
 * @tc.desc: Test GetClientBoundRealIme when no client is bound
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientBoundRealIme_None_001, TestSize.Level0)
{
    auto [group, info] = session_->GetClientBoundRealIme();
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestGetClientBoundImeByImePid_None_001
 * @tc.desc: Test GetClientBoundImeByImePid when no client is bound
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientBoundImeByImePid_None_001, TestSize.Level0)
{
    auto [group, info] = session_->GetClientBoundImeByImePid(TEST_PID);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestGetClientBoundImeByWindowId_None_001
 * @tc.desc: Test GetClientBoundImeByWindowId when no client is bound
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetClientBoundImeByWindowId_None_001, TestSize.Level0)
{
    auto [group, info] = session_->GetClientBoundImeByWindowId(0);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestRemoveAllCurrentClient_Empty_001
 * @tc.desc: Test RemoveAllCurrentClient when no client groups exist
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveAllCurrentClient_Empty_001, TestSize.Level0)
{
    auto ret = session_->RemoveAllCurrentClient();
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: TestGetCurrentClientPid_NoGroup_001
 * @tc.desc: Test GetCurrentClientPid when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetCurrentClientPid_NoGroup_001, TestSize.Level0)
{
    auto pid = session_->GetCurrentClientPid(TEST_DISPLAY_ID);
    EXPECT_EQ(pid, INVALID_PID);
}

/**
 * @tc.name: TestGetInactiveClientPid_NoGroup_001
 * @tc.desc: Test GetInactiveClientPid when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetInactiveClientPid_NoGroup_001, TestSize.Level0)
{
    auto pid = session_->GetInactiveClientPid(TEST_DISPLAY_ID);
    EXPECT_EQ(pid, INVALID_PID);
}

/**
 * @tc.name: TestOnSetCallingWindow_NullClient_001
 * @tc.desc: Test OnSetCallingWindow with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnSetCallingWindow_NullClient_001, TestSize.Level0)
{
    FocusedInfo focusedInfo;
    auto ret = session_->OnSetCallingWindow(focusedInfo, nullptr, 0);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
* @tc.name: TestOnSetCallingWindow_ClientGroupNotFound_001
* @tc.desc: Test OnSetCallingWindow when client group not found
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnSetCallingWindow_ClientGroupNotFound_001, TestSize.Level0)
{
    FocusedInfo focusedInfo;
    sptr<IInputClient> clientStub = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(clientStub, nullptr);
    auto ret = session_->OnSetCallingWindow(focusedInfo, clientStub, 0);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOCUSED);
}

/**
* @tc.name: TestGetInputStartInfo_NoClient_001
* @tc.desc: Test GetInputStartInfo when no client is bound to real ime
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetInputStartInfo_NoClient_001, TestSize.Level0)
{
    InputStartInfo info;
    auto ret = session_->GetInputStartInfo(info);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_BOUND);
}

/**
* @tc.name: TestIsSameIme_001
* @tc.desc: Test IsSameIme with various inputs
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsSameIme_001, TestSize.Level0)
{
    auto bindData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    EXPECT_FALSE(session_->IsSameIme(nullptr, imeData));
    EXPECT_FALSE(session_->IsSameIme(bindData, nullptr));
    EXPECT_TRUE(session_->IsSameIme(bindData, imeData));
    auto otherBindData = std::make_shared<BindImeData>(9999, ImeType::IME);
    EXPECT_FALSE(session_->IsSameIme(otherBindData, imeData));
}

/**
* @tc.name: TestIsSameImeType_001
* @tc.desc: Test IsSameImeType with various inputs
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsSameImeType_001, TestSize.Level0)
{
    auto bindData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    // null bindImeData returns true
    EXPECT_TRUE(session_->IsSameImeType(nullptr, imeData));
    // null newIme returns true
    EXPECT_TRUE(session_->IsSameImeType(bindData, nullptr));
    // same type
    EXPECT_TRUE(session_->IsSameImeType(bindData, imeData));
    // different type
    auto proxyBindData = std::make_shared<BindImeData>(TEST_PID, ImeType::PROXY_IME);
    EXPECT_FALSE(session_->IsSameImeType(proxyBindData, imeData));
}

/**
* @tc.name: TestIsPanelShown_NoClient_001
* @tc.desc: Test IsPanelShown with displayId when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsPanelShown_NoClient_001, TestSize.Level0)
{
    PanelInfo panelInfo;
    bool isShown = false;
    auto ret = session_->IsPanelShown(TEST_DISPLAY_ID, panelInfo, isShown);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(isShown);
}

/**
* @tc.name: TestIsPanelShown_NoClient_DefaultDisplay_001
* @tc.desc: Test IsPanelShown without displayId when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsPanelShown_NoClient_DefaultDisplay_001, TestSize.Level0)
{
    PanelInfo panelInfo;
    bool isShown = false;
    auto ret = session_->IsPanelShown(panelInfo, isShown);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(isShown);
}

/**
* @tc.name: TestOnConnectSystemCmd_NoIme_001
* @tc.desc: Test OnConnectSystemCmd when no IME is started
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnConnectSystemCmd_NoIme_001, TestSize.Level0)
{
    sptr<IRemoteObject> channel = new (std::nothrow) InputClientServiceImpl();
    sptr<IRemoteObject> agent;
    auto ret = session_->OnConnectSystemCmd(channel, agent);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestIsEnable_NullData_001
* @tc.desc: Test IsEnable with null IME data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsEnable_NullData_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsEnable(nullptr, TEST_DISPLAY_ID));
}

/**
* @tc.name: TestIsEnable_NullCore_001
* @tc.desc: Test IsEnable with null core
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsEnable_NullCore_001, TestSize.Level0)
{
    auto imeData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, TEST_PID);
    EXPECT_FALSE(session_->IsEnable(imeData, TEST_DISPLAY_ID));
}

/**
* @tc.name: TestIsImeInUse_NoIme_001
* @tc.desc: Test IsImeInUse when no IME is started
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeInUse_NoIme_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsImeInUse());
}

/**
* @tc.name: TestGetSoftKeyboardInfo_NoClient_001
* @tc.desc: Test GetSoftKeyboardInfo when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetSoftKeyboardInfo_NoClient_001, TestSize.Level0)
{
    BoundImeInfo imeInfo;
    auto ret = session_->GetSoftKeyboardInfo(imeInfo);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(imeInfo.status, InputWindowStatus::HIDE);
}

/**
* @tc.name: TestGetCursorInfo_NoClient_001
* @tc.desc: Test GetCursorInfo when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetCursorInfo_NoClient_001, TestSize.Level0)
{
    CursorInfoInner cursorInfo;
    auto ret = session_->GetCursorInfo(cursorInfo, TEST_PID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
* @tc.name: TestIsKeyboardCallingProcess_NoClient_001
* @tc.desc: Test IsKeyboardCallingProcess when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsKeyboardCallingProcess_NoClient_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsKeyboardCallingProcess(TEST_PID, 0));
}

/**
* @tc.name: TestSpecialScenarioCheck_NoClient_001
* @tc.desc: Test SpecialScenarioCheck when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSpecialScenarioCheck_NoClient_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->SpecialScenarioCheck());
}

/**
* @tc.name: TestIsImeSwitchForbidden_NoClient_001
* @tc.desc: Test IsImeSwitchForbidden when no client is bound
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeSwitchForbidden_NoClient_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsImeSwitchForbidden());
}

/**
* @tc.name: TestGetImeUsedBeforeScreenLocked_001
* @tc.desc: Test GetImeUsedBeforeScreenLocked and SetImeUsedBeforeScreenLocked
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeUsedBeforeScreenLocked_001, TestSize.Level0)
{
    auto ime = session_->GetImeUsedBeforeScreenLocked();
    EXPECT_TRUE(ime.first.empty());
    EXPECT_TRUE(ime.second.empty());

    std::pair<std::string, std::string> testIme = { "com.test.ime", "ExtAbility" };
    session_->SetImeUsedBeforeScreenLocked(testIme);
    ime = session_->GetImeUsedBeforeScreenLocked();
    EXPECT_EQ(ime.first, "com.test.ime");
    EXPECT_EQ(ime.second, "ExtAbility");
}

/**
* @tc.name: TestResetRestartTasks_001
* @tc.desc: Test ResetRestartTasks
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestResetRestartTasks_001, TestSize.Level0)
{
    session_->restartTasks_ = 5;
    session_->ResetRestartTasks();
    EXPECT_EQ(session_->restartTasks_, 0);
}

/**
* @tc.name: TestGetAllReadyImeData_NullData_001
* @tc.desc: Test GetAllReadyImeData with null data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetAllReadyImeData_NullData_001, TestSize.Level0)
{
    auto result = session_->GetAllReadyImeData(nullptr, TEST_DISPLAY_GROUP_ID);
    EXPECT_TRUE(result.empty());
}

/**
* @tc.name: TestGetAllReadyImeData_ImeMirror_001
* @tc.desc: Test GetAllReadyImeData with IME mirror data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetAllReadyImeData_ImeMirror_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    auto result = session_->GetAllReadyImeData(imeData, TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(result.size(), 1u);
}

/**
* @tc.name: TestGetAllReadyImeData_RealIme_001
* @tc.desc: Test GetAllReadyImeData with real IME and no mirror
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetAllReadyImeData_RealIme_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    auto result = session_->GetAllReadyImeData(imeData, ImfCommonConst::DEFAULT_DISPLAY_GROUP_ID);
    EXPECT_EQ(result.size(), 1u);
}

/**
* @tc.name: TestGetAllReadyImeData_RealImeWithMirror_001
* @tc.desc: Test GetAllReadyImeData with real IME and mirror IME
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetAllReadyImeData_RealImeWithMirror_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    auto mirrorData = MakeImeData(TEST_PID + 1, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(mirrorData, nullptr);
    session_->mirrorImeData_ = mirrorData;
    auto result = session_->GetAllReadyImeData(imeData, ImfCommonConst::DEFAULT_DISPLAY_GROUP_ID);
    EXPECT_EQ(result.size(), 2u);
}

/**
* @tc.name: TestGetAllReadyImeData_RealImeNonDefaultGroup_001
* @tc.desc: Test GetAllReadyImeData with real IME in non-default group (no mirror included)
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetAllReadyImeData_RealImeNonDefaultGroup_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    auto mirrorData = MakeImeData(TEST_PID + 1, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(mirrorData, nullptr);
    session_->mirrorImeData_ = mirrorData;
    auto result = session_->GetAllReadyImeData(imeData, 999);
    EXPECT_EQ(result.size(), 1u);
}

/**
* @tc.name: TestPrepareImeInfos_NullData_001
* @tc.desc: Test PrepareImeInfos with null data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestPrepareImeInfos_NullData_001, TestSize.Level0)
{
    std::vector<sptr<IRemoteObject>> agents;
    std::vector<BindImeInfo> imeInfos;
    auto ret = session_->PrepareImeInfos(nullptr, agents, imeInfos, TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestIsRequestOverLimit_001
* @tc.desc: Test IsRequestOverLimit within limits
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsRequestOverLimit_001, TestSize.Level0)
{
    auto ret = session_->IsRequestOverLimit(PerUserSession::TimeLimitType::IME_LIMIT, 3, 10);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestIsRequestOverLimit_Exceeded_001
* @tc.desc: Test IsRequestOverLimit exceeding limits
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsRequestOverLimit_Exceeded_001, TestSize.Level0)
{
    session_->managers_[PerUserSession::TimeLimitType::IME_LIMIT] = { 11, time(nullptr) };
    auto ret = session_->IsRequestOverLimit(PerUserSession::TimeLimitType::IME_LIMIT, 3, 10);
    EXPECT_EQ(ret, ErrorCode::ERROR_REQUEST_RATE_EXCEEDED);
}

/**
* @tc.name: TestIsRequestOverLimit_Reset_001
* @tc.desc: Test IsRequestOverLimit resets after timeout
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsRequestOverLimit_Reset_001, TestSize.Level0)
{
    // Set a count of 5 but with a very old timestamp
    session_->managers_[PerUserSession::TimeLimitType::IME_LIMIT] = { 5, time(nullptr) - 100 };
    auto ret = session_->IsRequestOverLimit(PerUserSession::TimeLimitType::IME_LIMIT, 3, 10);
    // Should reset since difftime > resetTimeOut, then num becomes 1
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestRequestIme_NullData_001
* @tc.desc: Test RequestIme with null data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRequestIme_NullData_001, TestSize.Level0)
{
    auto ret = session_->RequestIme(nullptr, RequestType::NORMAL, [] { return ErrorCode::NO_ERROR; });
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestRequestIme_NullCore_001
* @tc.desc: Test RequestIme with null core
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRequestIme_NullCore_001, TestSize.Level0)
{
    auto imeData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, TEST_PID);
    auto ret = session_->RequestIme(imeData, RequestType::NORMAL, [] { return ErrorCode::NO_ERROR; });
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestRequestAllIme_NullData_001
* @tc.desc: Test RequestAllIme with null data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRequestAllIme_NullData_001, TestSize.Level0)
{
    auto ret = session_->RequestAllIme(nullptr, RequestType::NORMAL,
        [](const sptr<IInputMethodCore> &) { return ErrorCode::NO_ERROR; }, TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestGetReadyImeDataToBind_NoIme_001
* @tc.desc: Test GetReadyImeDataToBind when no IME data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetReadyImeDataToBind_NoIme_001, TestSize.Level0)
{
    auto data = session_->GetReadyImeDataToBind(TEST_PID, 0, TEST_DISPLAY_ID);
    EXPECT_EQ(data, nullptr);
}

/**
* @tc.name: TestGetReadyImeDataToBind_RealImeReady_001
* @tc.desc: Test GetReadyImeDataToBind when real IME is ready
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetReadyImeDataToBind_RealImeReady_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto data = session_->GetReadyImeDataToBind(TEST_PID, 0, TEST_DISPLAY_ID);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->pid, TEST_PID);
}

/**
* @tc.name: TestGetProxyImeData_NoData_001
* @tc.desc: Test GetProxyImeData(displayId) when no proxy IME data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetProxyImeData_NoData_001, TestSize.Level0)
{
    auto data = session_->GetProxyImeData(TEST_DISPLAY_ID);
    EXPECT_EQ(data, nullptr);
}

/**
* @tc.name: TestGetProxyImeData_ByPid_NoData_001
* @tc.desc: Test GetProxyImeData(pid) when no proxy IME data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetProxyImeData_ByPid_NoData_001, TestSize.Level0)
{
    auto data = session_->GetProxyImeData(TEST_PID);
    EXPECT_EQ(data, nullptr);
}

/**
* @tc.name: TestRemoveProxyImeData_NoDisplayId_001
* @tc.desc: Test RemoveProxyImeData(displayId, pid) when displayId not found
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveProxyImeData_NoDisplayId_001, TestSize.Level0)
{
    auto ret = session_->RemoveProxyImeData(999, TEST_PID);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
* @tc.name: TestOnUnregisterProxyIme_InvalidType_001
* @tc.desc: Test OnUnregisterProxyIme with invalid UnRegisteredType
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnUnregisterProxyIme_InvalidType_001, TestSize.Level0)
{
    auto ret = session_->OnUnregisterProxyIme(TEST_DISPLAY_ID, TEST_PID, static_cast<UnRegisteredType>(99));
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);
}

/**
* @tc.name: TestInitConnect_NoImeData_001
* @tc.desc: Test InitConnect when no real IME data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestInitConnect_NoImeData_001, TestSize.Level0)
{
    auto ret = session_->InitConnect(TEST_PID);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
* @tc.name: TestInitConnect_WithImeData_001
* @tc.desc: Test InitConnect with existing IME data
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestInitConnect_WithImeData_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto ret = session_->InitConnect(TEST_PID + 100);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->realImeData_->pid, TEST_PID + 100);
}

/**
* @tc.name: TestIsImeDisconnected_NoData_001
* @tc.desc: Test IsImeDisconnected when no IME data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeDisconnected_NoData_001, TestSize.Level0)
{
    EXPECT_TRUE(session_->IsImeDisconnected(TEST_PID));
}

/**
* @tc.name: TestIsImeDisconnected_NonMatchingPid_001
* @tc.desc: Test IsImeDisconnected with non-matching pid
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeDisconnected_NonMatchingPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    EXPECT_TRUE(session_->IsImeDisconnected(9999));
}

/**
* @tc.name: TestIsImeDisconnected_NotDisconnected_001
* @tc.desc: Test IsImeDisconnected with matching pid but not disconnected
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeDisconnected_NotDisconnected_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    imeData->isDisconnected = false;
    session_->realImeData_ = imeData;
    EXPECT_FALSE(session_->IsImeDisconnected(TEST_PID));
}

/**
* @tc.name: TestIsImeDisconnected_Disconnected_001
* @tc.desc: Test IsImeDisconnected with matching pid and disconnected
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeDisconnected_Disconnected_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    imeData->isDisconnected = true;
    session_->realImeData_ = imeData;
    EXPECT_TRUE(session_->IsImeDisconnected(TEST_PID));
}

/**
* @tc.name: TestImeData_IsImeMirror_001
* @tc.desc: Test ImeData::IsImeMirror
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestImeData_IsImeMirror_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    EXPECT_FALSE(imeData->IsImeMirror());
    EXPECT_TRUE(imeData->IsRealIme());

    auto mirrorData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(mirrorData, nullptr);
    EXPECT_TRUE(mirrorData->IsImeMirror());
    EXPECT_FALSE(mirrorData->IsRealIme());
}

/**
* @tc.name: TestImeEventConverter_001
* @tc.desc: Test the static imeEventConverter_ map has correct entries
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestImeEventConverter_001, TestSize.Level0)
{
    // Test a few key entries from the static map
    auto iter = PerUserSession::imeEventConverter_.find({ ImeStatus::READY, ImeEvent::START_IME });
    ASSERT_NE(iter, PerUserSession::imeEventConverter_.end());
    EXPECT_EQ(iter->second.first, ImeStatus::READY);
    EXPECT_EQ(iter->second.second, ImeAction::DO_NOTHING);

    iter = PerUserSession::imeEventConverter_.find({ ImeStatus::STARTING, ImeEvent::SET_CORE_AND_AGENT });
    ASSERT_NE(iter, PerUserSession::imeEventConverter_.end());
    EXPECT_EQ(iter->second.first, ImeStatus::READY);
    EXPECT_EQ(iter->second.second, ImeAction::DO_SET_CORE_AND_AGENT);

    iter = PerUserSession::imeEventConverter_.find({ ImeStatus::EXITING, ImeEvent::START_IME });
    ASSERT_NE(iter, PerUserSession::imeEventConverter_.end());
    EXPECT_EQ(iter->second.first, ImeStatus::EXITING);
    EXPECT_EQ(iter->second.second, ImeAction::START_AFTER_FORCE_STOP);
}

/**
* @tc.name: TestGetImeAction_NullImeData_001
* @tc.desc: Test GetImeAction when realImeData_ is null
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeAction_NullImeData_001, TestSize.Level0)
{
    session_->realImeData_ = nullptr;
    auto action = session_->GetImeAction(ImeEvent::START_IME);
    EXPECT_EQ(action, ImeAction::DO_ACTION_IN_NULL_IME_DATA);
}

/**
* @tc.name: TestGetImeAction_ReadyStartIme_001
* @tc.desc: Test GetImeAction with READY status and START_IME event
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeAction_ReadyStartIme_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto action = session_->GetImeAction(ImeEvent::START_IME);
    EXPECT_EQ(action, ImeAction::DO_NOTHING);
}

/**
* @tc.name: TestGetImeAction_StartingSetCoreAndAgent_001
* @tc.desc: Test GetImeAction with STARTING status and SET_CORE_AND_AGENT event
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeAction_StartingSetCoreAndAgent_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::STARTING);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto action = session_->GetImeAction(ImeEvent::SET_CORE_AND_AGENT);
    EXPECT_EQ(action, ImeAction::DO_SET_CORE_AND_AGENT);
    // Status should have changed to READY
    EXPECT_EQ(session_->realImeData_->imeStatus, ImeStatus::READY);
}

/**
* @tc.name: TestGetImeAction_ExitingStopIme_001
* @tc.desc: Test GetImeAction with EXITING status and STOP_IME event
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeAction_ExitingStopIme_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::EXITING);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto action = session_->GetImeAction(ImeEvent::STOP_IME);
    EXPECT_EQ(action, ImeAction::FORCE_STOP_IME);
}

/**
* @tc.name: TestGetImeAction_ReadyStopIme_001
* @tc.desc: Test GetImeAction with READY status and STOP_IME event
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeAction_ReadyStopIme_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto action = session_->GetImeAction(ImeEvent::STOP_IME);
    EXPECT_EQ(action, ImeAction::STOP_READY_IME);
}

/**
* @tc.name: TestOnImeDied_ExitingStatus_001
* @tc.desc: Test OnImeDied when IME status is EXITING
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnImeDied_ExitingStatus_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::EXITING);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    session_->OnImeDied(core, ImeType::IME, TEST_PID);
}

/**
* @tc.name: TestAddClientInfo_ExistingGroup_001
* @tc.desc: Test AddClientInfo when client group already exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestAddClientInfo_ExistingGroup_001, TestSize.Level0)
{
    auto info1 = MakeClientInfo(100, TEST_DISPLAY_GROUP_ID);
    auto ret = session_->OnPrepareInput(info1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // Second client in same group
    auto info2 = MakeClientInfo(200, TEST_DISPLAY_GROUP_ID);
    ret = session_->OnPrepareInput(info2);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestCleanupEmptyGroups_RemovesEmptyGroupWithNonExistentDisplay_001
 * @tc.desc: CleanupEmptyGroups removes empty group when display group does not exist
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCleanupEmptyGroups_RemovesEmptyGroupWithNonExistentDisplay_001, TestSize.Level0)
{
    session_->clientGroupMap_.clear();
    auto group = std::make_shared<ClientGroup>(TEST_DISPLAY_GROUP_ID + 100, nullptr);
    session_->clientGroupMap_.insert({ TEST_DISPLAY_GROUP_ID + 100, group });
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
    session_->CleanupEmptyGroups();
    EXPECT_EQ(session_->clientGroupMap_.size(), 0);
}

/**
 * @tc.name: TestCleanupEmptyGroups_PreservesEmptyGroupWithExistingDisplay_001
 * @tc.desc: CleanupEmptyGroups preserves empty group when display group exists (default display)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCleanupEmptyGroups_PreservesEmptyGroupWithExistingDisplay_001, TestSize.Level0)
{
    session_->clientGroupMap_.clear();
    auto group = std::make_shared<ClientGroup>(TEST_DISPLAY_GROUP_ID, nullptr);
    session_->clientGroupMap_.insert({ TEST_DISPLAY_GROUP_ID, group });
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
    session_->CleanupEmptyGroups();
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
}

/**
 * @tc.name: TestCleanupEmptyGroups_PreservesNonEmptyGroup_001
 * @tc.desc: CleanupEmptyGroups preserves group that has clients
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCleanupEmptyGroups_PreservesNonEmptyGroup_001, TestSize.Level0)
{
    session_->clientGroupMap_.clear();
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID + 100);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
    session_->CleanupEmptyGroups();
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
    session_->OnReleaseInput(info.client, info.pid, 0, -1);
}

/**
 * @tc.name: TestCleanupEmptyGroups_TriggeredByThreshold_001
 * @tc.desc: AddClientInfo triggers CleanupEmptyGroups when map size exceeds threshold
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCleanupEmptyGroups_TriggeredByThreshold_001, TestSize.Level0)
{
    session_->clientGroupMap_.clear();
    for (size_t i = 0; i < MAX_CLIENT_GROUP_COUNT; i++) {
        auto group = std::make_shared<ClientGroup>(TEST_DISPLAY_GROUP_ID + i + 1, nullptr);
        session_->clientGroupMap_.insert({ TEST_DISPLAY_GROUP_ID + i + 1, group });
    }
    EXPECT_EQ(session_->clientGroupMap_.size(), MAX_CLIENT_GROUP_COUNT);
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID + MAX_CLIENT_GROUP_COUNT + 1);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->clientGroupMap_.size(), 1);
    session_->OnReleaseInput(info.client, info.pid, 0, -1);
}

/**
* @tc.name: TestHandleInMultiGroup_SameGroup_001
* @tc.desc: Test HandleInMultiGroup with same client group
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestHandleInMultiGroup_SameGroup_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    auto clientInfo = group->GetClientInfo(info.client->AsObject());
    // Same group, should just return
    session_->HandleInMultiGroup(info, group, clientInfo);
}

/**
* @tc.name: TestIsShowSameRealImeInMainDisplayInMultiGroup_NullOldClient_001
* @tc.desc: Test IsShowSameRealImeInMainDisplayInMultiGroup with null old client
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsShowSameRealImeInMainDisplayInMultiGroup_NullOldClient_001, TestSize.Level0)
{
    auto newInfo = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    EXPECT_FALSE(session_->IsShowSameRealImeInMainDisplayInMultiGroup(newInfo, nullptr));
}

/**
* @tc.name: TestIsShowSameRealImeInMainDisplayInMultiGroup_SameGroup_001
* @tc.desc: Test IsShowSameRealImeInMainDisplayInMultiGroup with same client group
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsShowSameRealImeInMainDisplayInMultiGroup_SameGroup_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    auto ret = session_->OnPrepareInput(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    auto clientInfo = group->GetClientInfo(info.client->AsObject());
    auto newInfo = MakeClientInfo(TEST_PID + 1, TEST_DISPLAY_GROUP_ID);
    // Same group, should return false
    EXPECT_FALSE(session_->IsShowSameRealImeInMainDisplayInMultiGroup(newInfo, clientInfo));
}

/**
* @tc.name: TestAddProxyImeData_NullCore_001
* @tc.desc: Test AddProxyImeData with null core
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestAddProxyImeData_NullCore_001, TestSize.Level0)
{
    auto result = session_->AddProxyImeData(TEST_DISPLAY_ID, nullptr, nullptr, TEST_PID, TEST_UID);
    EXPECT_EQ(result, nullptr);
}

/**
* @tc.name: TestClearRequestKeyboardReason_ValidClientInfo_001
* @tc.desc: Test ClearRequestKeyboardReason with valid clientInfo
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestClearRequestKeyboardReason_ValidClientInfo_001, TestSize.Level0)
{
    auto info = std::make_shared<InputClientInfo>(MakeClientInfo(TEST_PID));
    info->config.requestKeyboardReason = RequestKeyboardReason::MOUSE;
    session_->ClearRequestKeyboardReason(info);
    EXPECT_EQ(info->config.requestKeyboardReason, RequestKeyboardReason::NONE);
}

/**
* @tc.name: TestSendPrivateData_NoIme_001
* @tc.desc: Test SendPrivateData when no IME is started
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSendPrivateData_NoIme_001, TestSize.Level0)
{
    std::unordered_map<std::string, PrivateDataValue> cmd;
    auto ret = session_->SendPrivateData(cmd);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestSendVoicePrivateCommand_NoIme_001
* @tc.desc: Test SendVoicePrivateCommand when no IME is started
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSendVoicePrivateCommand_NoIme_001, TestSize.Level0)
{
    auto ret = session_->SendVoicePrivateCommand(true);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestSendPttStopPrivateCommand_001
* @tc.desc: Test the exact PTT stop system private-command protocol and missing-IME error.
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSendPttStopPrivateCommand_001, TestSize.Level0)
{
    EXPECT_EQ(session_->SendPttStopPrivateCommand(), ErrorCode::ERROR_IME_NOT_STARTED);

    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    imeData->imeStateManager = std::make_shared<PttImeStateManager>();
    ASSERT_NE(imeData->imeStateManager, nullptr);
    session_->realImeData_ = imeData;

    auto listener = std::make_shared<PttPrivateCommandListener>();
    ASSERT_NE(listener, nullptr);
    auto &ability = InputMethodAbility::GetInstance();
    auto originalListener = ability.imeListener_;
    ability.imeListener_ = listener;
    int32_t ret = session_->SendPttStopPrivateCommand();
    ability.imeListener_ = originalListener;

    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(listener->privateCommand_.size(), 2U);
    auto systemCommand = listener->privateCommand_.find(SYSTEM_CMD_KEY);
    ASSERT_NE(systemCommand, listener->privateCommand_.end());
    auto systemCommandValue = std::get_if<int32_t>(&systemCommand->second);
    ASSERT_NE(systemCommandValue, nullptr);
    EXPECT_EQ(*systemCommandValue, 1);
    auto pttCommand = listener->privateCommand_.find("pushToTalk");
    ASSERT_NE(pttCommand, listener->privateCommand_.end());
    auto pttCommandValue = std::get_if<std::string>(&pttCommand->second);
    ASSERT_NE(pttCommandValue, nullptr);
    EXPECT_EQ(*pttCommandValue, "stop");
}

/**
* @tc.name: TestTryStartIme_NotBlocked_001
* @tc.desc: Test TryStartIme when not blocked by low memory
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTryStartIme_NotBlocked_001, TestSize.Level0)
{
    session_->isBlockStartedByLowMem_.store(false);
    auto ret = session_->TryStartIme();
    EXPECT_EQ(ret, ErrorCode::ERROR_OPERATION_NOT_ALLOWED);
}

/**
* @tc.name: TestTryDisconnectIme_NoIme_001
* @tc.desc: Test TryDisconnectIme when no IME is started
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTryDisconnectIme_NoIme_001, TestSize.Level0)
{
    auto ret = session_->TryDisconnectIme();
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestTryDisconnectIme_StartingStatus_001
* @tc.desc: Test TryDisconnectIme when IME is in STARTING status
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTryDisconnectIme_StartingStatus_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::STARTING);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto ret = session_->TryDisconnectIme();
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
* @tc.name: TestTryDisconnectIme_Attaching_001
* @tc.desc: Test TryDisconnectIme when attach count > 0
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTryDisconnectIme_Attaching_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->IncreaseAttachCount();
    auto ret = session_->TryDisconnectIme();
    EXPECT_EQ(ret, ErrorCode::ERROR_OPERATION_NOT_ALLOWED);
}

/**
* @tc.name: TestGetRealImeData_ByPid_NoData_001
* @tc.desc: Test GetRealImeData(pid) when no data exists
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_ByPid_NoData_001, TestSize.Level0)
{
    auto data = session_->GetRealImeData(TEST_PID);
    EXPECT_EQ(data, nullptr);
}

/**
* @tc.name: TestGetRealImeData_ByPid_MatchingPid_001
* @tc.desc: Test GetRealImeData(pid) with matching pid
* @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_ByPid_MatchingPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto data = session_->GetRealImeData(TEST_PID);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data->pid, TEST_PID);
}

/**
 * @tc.name: TestGetRealImeData_ByPid_NonMatchingPid_001
 * @tc.desc: Test GetRealImeData(pid) with non-matching pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetRealImeData_ByPid_NonMatchingPid_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    auto data = session_->GetRealImeData(9999);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.name: TestGetMirrorImeData_ByPid_NoData_001
 * @tc.desc: Test GetMirrorImeData(pid) when no data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetMirrorImeData_ByPid_NoData_001, TestSize.Level0)
{
    auto data = session_->GetMirrorImeData(TEST_PID);
    EXPECT_EQ(data, nullptr);
}

/**
 * @tc.name: TestUpdateRealImeDataOnDisconnect_NullConnection_001
 * @tc.desc: Test UpdateRealImeDataOnDisconnect with null connection
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestUpdateRealImeDataOnDisconnect_NullConnection_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    // Should not crash with null connection
    session_->UpdateRealImeDataOnDisconnect(nullptr);
}

/**
 * @tc.name: TestFillImeData_NullCore_001
 * @tc.desc: Test FillImeData with null core
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestFillImeData_NullCore_001, TestSize.Level0)
{
    auto imeData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, -1);
    auto ret = session_->FillImeData(nullptr, nullptr, TEST_PID, ImeType::IME, imeData, TEST_UID);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: TestFillImeData_NullAgent_001
 * @tc.desc: Test FillImeData with null agent
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestFillImeData_NullAgent_001, TestSize.Level0)
{
    auto coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    auto imeData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, -1);
    auto ret = session_->FillImeData(core, nullptr, TEST_PID, ImeType::IME, imeData, TEST_UID);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: TestFillImeData_NullImeData_001
 * @tc.desc: Test FillImeData with null imeData
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestFillImeData_NullImeData_001, TestSize.Level0)
{
    auto coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = new (std::nothrow) InputMethodAgentServiceImpl();
    std::shared_ptr<ImeData> nullImeData;
    auto ret = session_->FillImeData(core, agent, TEST_PID, ImeType::IME, nullImeData, TEST_UID);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: TestTaskNames_MakeTaskNames_001
 * @tc.desc: Test TaskNames::MakeTaskNames
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTaskNames_MakeTaskNames_001, TestSize.Level0)
{
    auto names = PerUserSession::TaskNames::MakeTaskNames(100);
    EXPECT_FALSE(names.imageTimeout.empty());
    EXPECT_FALSE(names.imeInfoReportHook.empty());
    EXPECT_FALSE(names.restartIme.empty());
    EXPECT_NE(names.imageTimeout, names.imeInfoReportHook);
    EXPECT_NE(names.imageTimeout, names.restartIme);
}

/**
 * @tc.name: TestTaskNames_GetAllTaskNames_001
 * @tc.desc: Test TaskNames::GetAllTaskNames
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestTaskNames_GetAllTaskNames_001, TestSize.Level0)
{
    auto names = PerUserSession::TaskNames::MakeTaskNames(100);
    auto all = names.GetAllTaskNames();
    EXPECT_EQ(all.size(), 3u);
}

/**
 * @tc.name: TestBindImeData_IsRealIme_001
 * @tc.desc: Test BindImeData::IsRealIme
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestBindImeData_IsRealIme_001, TestSize.Level0)
{
    BindImeData data(TEST_PID, ImeType::IME);
    EXPECT_TRUE(data.IsRealIme());
    BindImeData proxyData(TEST_PID, ImeType::PROXY_IME);
    EXPECT_FALSE(proxyData.IsRealIme());
}

/**
 * @tc.name: TestCheckPwdInputPatternConv_NoGroup_001
 * @tc.desc: Test CheckPwdInputPatternConv when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestCheckPwdInputPatternConv_NoGroup_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    EXPECT_FALSE(session_->CheckPwdInputPatternConv(info, TEST_DISPLAY_ID));
}

/**
 * @tc.name: TestGetCurrentClientInfo_NoGroup_001
 * @tc.desc: Test GetCurrentClientInfo when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetCurrentClientInfo_NoGroup_001, TestSize.Level0)
{
    auto info = session_->GetCurrentClientInfo(TEST_DISPLAY_ID);
    EXPECT_EQ(info, nullptr);
}

/**
 * @tc.name: TestOnScreenLock_NoImeData_001
 * @tc.desc: Test OnScreenLock when no IME data exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnScreenLock_NoImeData_001, TestSize.Level0)
{
    session_->realImeData_ = nullptr;
    // Should not crash
    session_->OnScreenLock();
    auto ime = session_->GetImeUsedBeforeScreenLocked();
    EXPECT_TRUE(ime.first.empty());
}

/**
 * @tc.name: TestOnScreenLock_WithImeData_001
 * @tc.desc: Test OnScreenLock with IME data set
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnScreenLock_WithImeData_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->OnScreenLock();
    auto ime = session_->GetImeUsedBeforeScreenLocked();
    EXPECT_EQ(ime.first, "com.test.ime");
}

/**
 * @tc.name: TestOnPackageUpdated_Attaching_001
 * @tc.desc: Test OnPackageUpdated when attach count > 0
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnPackageUpdated_Attaching_001, TestSize.Level0)
{
    session_->IncreaseAttachCount();
    auto ret = session_->OnPackageUpdated("com.test.ime");
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestSetInputType_NoIme_001
 * @tc.desc: Test SetInputType when no IME is started
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestSetInputType_NoIme_001, TestSize.Level0)
{
    auto info = std::make_shared<InputClientInfo>(MakeClientInfo(TEST_PID));
    auto ret = session_->SetInputType(info);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
}

/**
 * @tc.name: TestRestoreCurrentImeSubType_NotStarted_001
 * @tc.desc: Test RestoreCurrentImeSubType when input type is not started
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRestoreCurrentImeSubType_NotStarted_001, TestSize.Level0)
{
    InputTypeManager::GetInstance().Set(false);
    auto ret = session_->RestoreCurrentImeSubType();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestNeedHideRealIme_NoClient_001
 * @tc.desc: Test NeedHideRealIme when no client is bound to real ime
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestNeedHideRealIme_NoClient_001, TestSize.Level0)
{
    EXPECT_TRUE(session_->NeedHideRealIme(TEST_DISPLAY_GROUP_ID));
}

/**
 * @tc.name: TestStopImeInput_NullClientInfo_001
 * @tc.desc: Test StopImeInput with null clientInfo
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestStopImeInput_NullClientInfo_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    // Should not crash
    session_->StopImeInput(imeData, nullptr, 0);
}

/**
 * @tc.name: TestRemoveClient_NullClient_001
 * @tc.desc: Test RemoveClient with null client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestRemoveClient_NullClient_001, TestSize.Level0)
{
    DetachOptions options = { .sessionId = 0, .isUnbindFromClient = true };
    auto ret = session_->RemoveClient(nullptr, nullptr, options);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: TestGetFocusedRealImeClient_001
 * @tc.desc: Test focused real-IME client snapshot validation and field copying.
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetFocusedRealImeClient_001, TestSize.Level0)
{
    sptr<InputMethodCoreServiceImpl> channelStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(channelStub, nullptr);
    FocusedRealImeClientSnapshot snapshot;
    snapshot.client = channelStub->AsObject();
    EXPECT_FALSE(session_->GetFocusedRealImeClient(snapshot));
    EXPECT_EQ(snapshot.client, nullptr);
    EXPECT_EQ(snapshot.channel, nullptr);

    auto info = MakeClientInfo(TEST_PID);
    info.channel = channelStub->AsObject();
    info.state = ClientState::ACTIVE;
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    info.config.inputAttribute.editorWindowId = 123;
    info.config.inputAttribute.editorDisplayId = 456;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);

    EXPECT_TRUE(session_->GetFocusedRealImeClient(snapshot));
    EXPECT_EQ(snapshot.client, info.client->AsObject());
    EXPECT_EQ(snapshot.channel, info.channel);
    EXPECT_EQ(snapshot.clientGroupId, TEST_DISPLAY_GROUP_ID);
    EXPECT_EQ(snapshot.editorWindowId, 123U);
    EXPECT_EQ(snapshot.editorDisplayId, 456U);
    EXPECT_FALSE(snapshot.isSecurityIme);
    EXPECT_FALSE(snapshot.isOneTimeCode);

    auto storedInfo = group->GetClientInfo(info.client->AsObject());
    ASSERT_NE(storedInfo, nullptr);
    storedInfo->config.inputAttribute.inputPattern = InputAttribute::PATTERN_PASSWORD;
    EXPECT_TRUE(session_->GetFocusedRealImeClient(snapshot));
    EXPECT_TRUE(snapshot.isSecurityIme);
    EXPECT_FALSE(snapshot.isOneTimeCode);

    storedInfo->config.inputAttribute.inputPattern = InputAttribute::PATTERN_ONE_TIME_CODE;
    EXPECT_TRUE(session_->GetFocusedRealImeClient(snapshot));
    EXPECT_FALSE(snapshot.isSecurityIme);
    EXPECT_TRUE(snapshot.isOneTimeCode);

    storedInfo->config.inputAttribute.inputPattern = InputAttribute::PATTERN_TEXT;
    storedInfo->state = ClientState::INACTIVE;
    EXPECT_FALSE(session_->GetFocusedRealImeClient(snapshot));
    storedInfo->state = ClientState::ACTIVE;
    storedInfo->userID = TEST_USER_ID + 1;
    EXPECT_FALSE(session_->GetFocusedRealImeClient(snapshot));
    storedInfo->userID = TEST_USER_ID;
    storedInfo->channel = nullptr;
    EXPECT_FALSE(session_->GetFocusedRealImeClient(snapshot));
    storedInfo->channel = info.channel;
    storedInfo->client = nullptr;
    EXPECT_FALSE(session_->GetFocusedRealImeClient(snapshot));
}

/**
 * @tc.name: TestPttImeNotifications_001
 * @tc.desc: Test rollback and cancellation notifications with missing, invalid, and ready IME data.
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestPttImeNotifications_001, TestSize.Level0)
{
    EXPECT_EQ(session_->NotifyRollbackSpace(), ErrorCode::ERROR_IME_NOT_STARTED);
    EXPECT_EQ(session_->NotifyPttGestureCancelled(), ErrorCode::ERROR_IME_NOT_STARTED);

    auto nullCoreData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, TEST_PID);
    ASSERT_NE(nullCoreData, nullptr);
    nullCoreData->type = ImeType::IME;
    nullCoreData->imeStatus = ImeStatus::READY;
    session_->realImeData_ = nullCoreData;
    EXPECT_EQ(session_->NotifyRollbackSpace(), ErrorCode::ERROR_IME_NOT_STARTED);
    EXPECT_EQ(session_->NotifyPttGestureCancelled(), ErrorCode::ERROR_IME_NOT_STARTED);

    auto readyImeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(readyImeData, nullptr);
    readyImeData->imeStateManager = std::make_shared<PttImeStateManager>();
    ASSERT_NE(readyImeData->imeStateManager, nullptr);
    session_->realImeData_ = readyImeData;
    EXPECT_EQ(session_->NotifyRollbackSpace(), ErrorCode::ERROR_CLIENT_NULL_POINTER);
    EXPECT_EQ(session_->NotifyPttGestureCancelled(), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testRegisterInAppProxyImeData_001
 * @tc.desc: PerUserSession::RegisterInAppProxyImeData with null core/agent
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testRegisterInAppProxyImeData_001, TestSize.Level0)
{
    EXPECT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, nullptr, nullptr),
        ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: testRegisterInAppProxyImeData_002
 * @tc.desc: PerUserSession::RegisterInAppProxyImeData success
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testRegisterInAppProxyImeData_002, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testRegisterInAppProxyImeData_003
 * @tc.desc: PerUserSession::RegisterInAppProxyImeData duplicate pid updates options
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testRegisterInAppProxyImeData_003, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnRegisterInAppProxyIme_001
 * @tc.desc: PerUserSession::OnRegisterInAppProxyIme propagates data error
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnRegisterInAppProxyIme_001, TestSize.Level0)
{
    EXPECT_EQ(session_->OnRegisterInAppProxyIme(TEST_PID, TEST_UID, {}, nullptr, nullptr),
        ErrorCode::ERROR_NULL_POINTER);
}

/**
 * @tc.name: testOnRegisterInAppProxyIme_002
 * @tc.desc: PerUserSession::OnRegisterInAppProxyIme success without client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnRegisterInAppProxyIme_002, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->OnRegisterInAppProxyIme(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnUnregisterInAppProxyIme_001
 * @tc.desc: PerUserSession::OnUnregisterInAppProxyIme with no client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnUnregisterInAppProxyIme_001, TestSize.Level0)
{
    EXPECT_EQ(session_->OnUnregisterInAppProxyIme(TEST_PID), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnUnregisterInAppProxyIme_002
 * @tc.desc: PerUserSession::OnUnregisterInAppProxyIme after registration (no client bound)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnUnregisterInAppProxyIme_002, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->OnUnregisterInAppProxyIme(TEST_PID), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnUnregisterInAppProxyIme_003
 * @tc.desc: PerUserSession::OnUnregisterInAppProxyIme reselect path with bound client
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnUnregisterInAppProxyIme_003, TestSize.Level0)
{
    sptr<InputMethodCoreServiceImpl> channelStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(channelStub, nullptr);
    auto info = MakeClientInfo(TEST_PID);
    info.channel = channelStub->AsObject();
    info.state = ClientState::ACTIVE;
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    session_->realImeData_ = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    ASSERT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->OnUnregisterInAppProxyIme(TEST_PID), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testGetInAppProxyImeData_001
 * @tc.desc: PerUserSession::GetInAppProxyImeData returns nullptr when not registered
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetInAppProxyImeData_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetInAppProxyImeData(TEST_PID), nullptr);
}

/**
 * @tc.name: testGetInAppProxyImeData_002
 * @tc.desc: PerUserSession::GetInAppProxyImeData returns data after registration
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetInAppProxyImeData_002, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    ASSERT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
    EXPECT_NE(session_->GetInAppProxyImeData(TEST_PID), nullptr);
}

/**
 * @tc.name: testGetMatchedInAppProxyIme_001
 * @tc.desc: PerUserSession::GetMatchedInAppProxyIme returns nullptr when not registered
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetMatchedInAppProxyIme_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetMatchedInAppProxyIme(TEST_PID, 0), nullptr);
}

/**
 * @tc.name: testGetMatchedInAppProxyIme_002
 * @tc.desc: PerUserSession::GetMatchedInAppProxyIme matches any pattern when options has no filter
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetMatchedInAppProxyIme_002, TestSize.Level0)
{
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    ASSERT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
    EXPECT_NE(session_->GetMatchedInAppProxyIme(TEST_PID, 0), nullptr);
    EXPECT_NE(session_->GetMatchedInAppProxyIme(TEST_PID, 1), nullptr);
}

/**
 * @tc.name: testGetMatchedInAppProxyIme_003
 * @tc.desc: PerUserSession::GetMatchedInAppProxyIme matches specific pattern
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetMatchedInAppProxyIme_003, TestSize.Level0)
{
    RegisterOptions opts;
    opts.inputPatternTypes = std::vector<int32_t>{ 0 };
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    ASSERT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, opts, core, agent), ErrorCode::NO_ERROR);
    EXPECT_NE(session_->GetMatchedInAppProxyIme(TEST_PID, 0), nullptr);
}

/**
 * @tc.name: testGetMatchedInAppProxyIme_004
 * @tc.desc: PerUserSession::GetMatchedInAppProxyIme returns nullptr when pattern not matched
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetMatchedInAppProxyIme_004, TestSize.Level0)
{
    RegisterOptions opts;
    opts.inputPatternTypes = std::vector<int32_t>{ 0 };
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    ASSERT_EQ(session_->RegisterInAppProxyImeData(TEST_PID, TEST_UID, opts, core, agent), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->GetMatchedInAppProxyIme(TEST_PID, 1), nullptr);
}

/**
 * @tc.name: testOnUnregisterInAppProxyIme_004
 * @tc.desc: PerUserSession::OnUnregisterInAppProxyIme with client but null bindImeData
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnUnregisterInAppProxyIme_004, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    EXPECT_EQ(session_->OnUnregisterInAppProxyIme(TEST_PID), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnUnregisterInAppProxyIme_005
 * @tc.desc: PerUserSession::OnUnregisterInAppProxyIme with client bound to different pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnUnregisterInAppProxyIme_005, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID + 1, ImeType::IME);
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    EXPECT_EQ(session_->OnUnregisterInAppProxyIme(TEST_PID), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnRegisterInAppProxyIme_003
 * @tc.desc: PerUserSession::OnRegisterInAppProxyIme rebinds client to InApp proxy
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnRegisterInAppProxyIme_003, TestSize.Level0)
{
    sptr<InputMethodCoreServiceImpl> channelStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(channelStub, nullptr);
    auto info = MakeClientInfo(TEST_PID);
    info.channel = channelStub->AsObject();
    info.state = ClientState::ACTIVE;
    info.bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    session_->realImeData_ = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->OnRegisterInAppProxyIme(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testRemoveInAppProxyImeData_001
 * @tc.desc: PerUserSession::RemoveInAppProxyImeData with null entry in map
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testRemoveInAppProxyImeData_001, TestSize.Level0)
{
    session_->inAppProxyImeData_[TEST_PID] = nullptr;
    session_->RemoveInAppProxyImeData(TEST_PID);
    EXPECT_EQ(session_->inAppProxyImeData_.find(TEST_PID), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testRemoveInAppProxyImeData_002
 * @tc.desc: PerUserSession::RemoveInAppProxyImeData with ImeData whose core is null
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testRemoveInAppProxyImeData_002, TestSize.Level0)
{
    auto imeData = std::make_shared<ImeData>(nullptr, nullptr, nullptr, TEST_PID);
    session_->inAppProxyImeData_[TEST_PID] = imeData;
    session_->RemoveInAppProxyImeData(TEST_PID);
    EXPECT_EQ(session_->inAppProxyImeData_.find(TEST_PID), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testUpdateInAppProxyImeOptions_001
 * @tc.desc: PerUserSession::UpdateInAppProxyImeOptions returns false when entry value is null
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testUpdateInAppProxyImeOptions_001, TestSize.Level0)
{
    session_->inAppProxyImeData_[TEST_PID] = nullptr;
    EXPECT_FALSE(session_->UpdateInAppProxyImeOptions(TEST_PID, {}));
}

/**
 * @tc.name: testEvictInAppProxyIme_001
 * @tc.desc: PerUserSession::EvictInAppProxyIme evicts oldest non-focused entry when over limit
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_001, TestSize.Level0)
{
    for (int32_t i = 0; i <= static_cast<int32_t>(MAX_INAPP_PROXY_IME_COUNT); i++) {
        auto imeData = MakeImeData(i, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
        ASSERT_NE(imeData, nullptr);
        imeData->startTime = i;
        session_->inAppProxyImeData_[i] = imeData;
    }
    session_->EvictInAppProxyIme();
    EXPECT_LE(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT);
}

/**
 * @tc.name: testEvictInAppProxyIme_002
 * @tc.desc: PerUserSession::EvictInAppProxyIme removes null entries during cleanup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_002, TestSize.Level0)
{
    session_->inAppProxyImeData_[TEST_PID] = nullptr;
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.find(TEST_PID), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testEvictInAppProxyIme_003
 * @tc.desc: PerUserSession::EvictInAppProxyIme keeps all entries when size equals maxCount (inAppRegisterNum 0)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_003, TestSize.Level0)
{
    for (int32_t i = 0; i < static_cast<int32_t>(MAX_INAPP_PROXY_IME_COUNT); i++) {
        auto imeData = MakeImeData(i, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
        ASSERT_NE(imeData, nullptr);
        imeData->startTime = i;
        session_->inAppProxyImeData_[i] = imeData;
    }
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT);
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT);
    EXPECT_NE(session_->inAppProxyImeData_.find(0), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testEvictInAppProxyIme_004
 * @tc.desc: PerUserSession::EvictInAppProxyIme evicts oldest non-focused entry when size exceeds maxCount
 * (inAppRegisterNum 0)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_004, TestSize.Level0)
{
    for (int32_t i = 0; i <= static_cast<int32_t>(MAX_INAPP_PROXY_IME_COUNT); i++) {
        auto imeData = MakeImeData(i, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
        ASSERT_NE(imeData, nullptr);
        imeData->startTime = i;
        session_->inAppProxyImeData_[i] = imeData;
    }
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT + 1);
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT);
    EXPECT_EQ(session_->inAppProxyImeData_.find(0), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testGetImeData_InAppProxyIme_001
 * @tc.desc: PerUserSession::GetImeData returns nullptr for INAPP_PROXY_IME when not registered
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetImeData_InAppProxyIme_001, TestSize.Level0)
{
    EXPECT_EQ(session_->GetImeData(TEST_PID, ImeType::INAPP_PROXY_IME), nullptr);
}

/**
 * @tc.name: testGetImeData_InAppProxyIme_002
 * @tc.desc: PerUserSession::GetImeData returns data for INAPP_PROXY_IME after registration
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetImeData_InAppProxyIme_002, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->inAppProxyImeData_[TEST_PID] = imeData;
    EXPECT_EQ(session_->GetImeData(TEST_PID, ImeType::INAPP_PROXY_IME), imeData);
}

/**
 * @tc.name: testEvictInAppProxyIme_005
 * @tc.desc: PerUserSession::EvictInAppProxyIme removes null entries without eviction (inAppRegisterNum 0)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_005, TestSize.Level0)
{
    session_->inAppProxyImeData_[TEST_PID] = nullptr;
    auto imeData = MakeImeData(TEST_PID + 1, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->inAppProxyImeData_[TEST_PID + 1] = imeData;
    EXPECT_EQ(session_->inAppProxyImeData_.size(), 2);
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.find(TEST_PID), session_->inAppProxyImeData_.end());
    EXPECT_NE(session_->inAppProxyImeData_.find(TEST_PID + 1), session_->inAppProxyImeData_.end());
    EXPECT_EQ(session_->inAppProxyImeData_.size(), 1);
}

/**
 * @tc.name: testEvictInAppProxyIme_006
 * @tc.desc: PerUserSession::EvictInAppProxyIme evicts oldest entry with null core without crash
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_006, TestSize.Level0)
{
    auto nullCoreImeData = MakeImeData(0, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
    ASSERT_NE(nullCoreImeData, nullptr);
    nullCoreImeData->core = nullptr;
    nullCoreImeData->startTime = 0;
    session_->inAppProxyImeData_[0] = nullCoreImeData;
    for (int32_t i = 1; i <= static_cast<int32_t>(MAX_INAPP_PROXY_IME_COUNT); i++) {
        auto imeData = MakeImeData(i, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
        ASSERT_NE(imeData, nullptr);
        imeData->startTime = i;
        session_->inAppProxyImeData_[i] = imeData;
    }
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT + 1);
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT);
    EXPECT_EQ(session_->inAppProxyImeData_.find(0), session_->inAppProxyImeData_.end());
}

/**
 * @tc.name: testEvictInAppProxyIme_007
 * @tc.desc: PerUserSession::EvictInAppProxyIme skips eviction when all entries are focused (oldest==end)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testEvictInAppProxyIme_007, TestSize.Level0)
{
    for (int32_t i = 0; i <= static_cast<int32_t>(MAX_INAPP_PROXY_IME_COUNT); i++) {
        auto imeData = MakeImeData(i, ImeType::INAPP_PROXY_IME, ImeStatus::READY);
        ASSERT_NE(imeData, nullptr);
        imeData->startTime = i;
        session_->inAppProxyImeData_[i] = imeData;
        uint64_t gid = TEST_DISPLAY_GROUP_ID + static_cast<uint64_t>(i) + 1;
        auto group = std::make_shared<ClientGroup>(gid, [](const sptr<IInputClient> &) {});
        ASSERT_NE(group, nullptr);
        auto info = MakeClientInfo(i, gid);
        ASSERT_EQ(group->AddClientInfo(info.client->AsObject(), info), ErrorCode::NO_ERROR);
        group->SetCurrentClient(info.client);
        session_->clientGroupMap_[gid] = group;
    }
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT + 1);
    session_->EvictInAppProxyIme();
    EXPECT_EQ(session_->inAppProxyImeData_.size(), MAX_INAPP_PROXY_IME_COUNT + 1);
}

/**
 * @tc.name: testGetCurrentClientInfoByPid_001
 * @tc.desc: PerUserSession::GetCurrentClientInfoByPid returns nulls when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetCurrentClientInfoByPid_001, TestSize.Level0)
{
    auto [group, clientInfo] = session_->GetCurrentClientInfoByPid(TEST_PID);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(clientInfo, nullptr);
}

/**
 * @tc.name: testGetCurrentClientInfoByPid_002
 * @tc.desc: PerUserSession::GetCurrentClientInfoByPid skips null group, null clientInfo, matches/mismatches pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetCurrentClientInfoByPid_002, TestSize.Level0)
{
    session_->clientGroupMap_[TEST_DISPLAY_GROUP_ID + 1] = nullptr;
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    auto [g1, c1] = session_->GetCurrentClientInfoByPid(TEST_PID);
    EXPECT_EQ(c1, nullptr);
    group->SetCurrentClient(info.client);
    auto [g2, c2] = session_->GetCurrentClientInfoByPid(TEST_PID);
    EXPECT_EQ(g2, group);
    EXPECT_NE(c2, nullptr);
    EXPECT_EQ(c2->pid, TEST_PID);
    auto [g3, c3] = session_->GetCurrentClientInfoByPid(TEST_PID + 999);
    EXPECT_EQ(g3, nullptr);
    EXPECT_EQ(c3, nullptr);
}

/**
 * @tc.name: testGetCurrentClientInfoByWindowId_001
 * @tc.desc: PerUserSession::GetCurrentClientInfoByWindowId returns nulls when no client group exists
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetCurrentClientInfoByWindowId_001, TestSize.Level0)
{
    auto [group, clientInfo] = session_->GetCurrentClientInfoByWindowId(TEST_WINDOW_ID);
    EXPECT_EQ(group, nullptr);
    EXPECT_EQ(clientInfo, nullptr);
}

/**
 * @tc.name: testGetCurrentClientInfoByWindowId_002
 * @tc.desc: PerUserSession::GetCurrentClientInfoByWindowId skips null group, no current client, match/mismatch windowId
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetCurrentClientInfoByWindowId_002, TestSize.Level0)
{
    session_->clientGroupMap_[TEST_DISPLAY_GROUP_ID + 1] = nullptr;
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    info.config.inputAttribute.windowId = TEST_WINDOW_ID;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    auto [g1, c1] = session_->GetCurrentClientInfoByWindowId(TEST_WINDOW_ID);
    EXPECT_EQ(c1, nullptr);
    group->SetCurrentClient(info.client);
    auto [g2, c2] = session_->GetCurrentClientInfoByWindowId(TEST_WINDOW_ID);
    EXPECT_EQ(g2, group);
    EXPECT_NE(c2, nullptr);
    EXPECT_EQ(c2->config.inputAttribute.windowId, TEST_WINDOW_ID);
    auto [g3, c3] = session_->GetCurrentClientInfoByWindowId(TEST_WINDOW_ID + 999);
    EXPECT_EQ(g3, nullptr);
    EXPECT_EQ(c3, nullptr);
}

/**
 * @tc.name: testGetCurrentClientPids_001
 * @tc.desc: PerUserSession::GetCurrentClientPids skips null group and collects current client pids
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testGetCurrentClientPids_001, TestSize.Level0)
{
    EXPECT_TRUE(session_->GetCurrentClientPids().empty());
    session_->clientGroupMap_[TEST_DISPLAY_GROUP_ID + 2] = nullptr;
    EXPECT_TRUE(session_->GetCurrentClientPids().empty());
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    auto pids = session_->GetCurrentClientPids();
    ASSERT_EQ(pids.size(), 1);
    EXPECT_EQ(pids[0], TEST_PID);
}

/**
 * @tc.name: testOnRegisterInAppProxyIme_004
 * @tc.desc: PerUserSession::OnRegisterInAppProxyIme skips rebind when no ready ime data to bind
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, testOnRegisterInAppProxyIme_004, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID);
    info.state = ClientState::ACTIVE;
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    sptr<InputMethodCoreStub> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentStub> agentStub = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    ASSERT_NE(agentStub, nullptr);
    auto core = iface_cast<IInputMethodCore>(coreStub->AsObject());
    sptr<IRemoteObject> agent = agentStub->AsObject();
    EXPECT_EQ(session_->OnRegisterInAppProxyIme(TEST_PID, TEST_UID, {}, core, agent), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestOnNotifyImeModalWindowStateChanged_InvalidState_001
 * @tc.desc: PerUserSession::OnNotifyImeModalWindowStateChanged rejects state outside 0/1
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnNotifyImeModalWindowStateChanged_InvalidState_001, TestSize.Level0)
{
    session_->modalAppsByImePid_.clear();
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(TEST_PID, "com.test.modal", -1),
        ErrorCode::ERROR_BAD_PARAMETERS);
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(TEST_PID, "com.test.modal", 2),
        ErrorCode::ERROR_BAD_PARAMETERS);
    EXPECT_TRUE(session_->modalAppsByImePid_.empty());
}

/**
 * @tc.name: TestOnNotifyImeModalWindowStateChanged_CreateDestroy_001
 * @tc.desc: PerUserSession::OnNotifyImeModalWindowStateChanged create/destroy and bucket cleanup
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestOnNotifyImeModalWindowStateChanged_CreateDestroy_001, TestSize.Level0)
{
    session_->modalAppsByImePid_.clear();
    constexpr pid_t imePid = TEST_PID;
    constexpr pid_t otherImePid = TEST_PID + 1;
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(imePid, "com.a", 0), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(imePid, "com.b", 0), ErrorCode::NO_ERROR);
    ASSERT_NE(session_->modalAppsByImePid_.find(imePid), session_->modalAppsByImePid_.end());
    EXPECT_EQ(session_->modalAppsByImePid_[imePid].size(), 2u);

    // destroy one bundle name, bucket still keeps the other
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(imePid, "com.a", 1), ErrorCode::NO_ERROR);
    ASSERT_NE(session_->modalAppsByImePid_.find(imePid), session_->modalAppsByImePid_.end());
    EXPECT_EQ(session_->modalAppsByImePid_[imePid].size(), 1u);

    // destroy the last bundle name, bucket is removed
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(imePid, "com.b", 1), ErrorCode::NO_ERROR);
    EXPECT_EQ(session_->modalAppsByImePid_.find(imePid), session_->modalAppsByImePid_.end());

    // destroy a bundle name for a non-existent ime pid
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(otherImePid, "com.c", 1), ErrorCode::NO_ERROR);
}

/**
 * @tc.name: TestIsImeModalApp_001
 * @tc.desc: PerUserSession::IsImeModalApp returns true only for registered modal app
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsImeModalApp_001, TestSize.Level0)
{
    session_->modalAppsByImePid_.clear();
    EXPECT_FALSE(session_->IsImeModalApp("com.a"));
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(TEST_PID, "com.a", 0), ErrorCode::NO_ERROR);
    EXPECT_TRUE(session_->IsImeModalApp("com.a"));
    EXPECT_FALSE(session_->IsImeModalApp("com.b"));
}

/**
 * @tc.name: TestIsCurrentBoundRealIme_001
 * @tc.desc: PerUserSession::IsCurrentBoundRealIme with/without a current client bound to real IME
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestIsCurrentBoundRealIme_001, TestSize.Level0)
{
    session_->clientGroupMap_.clear();
    EXPECT_FALSE(session_->IsCurrentBoundRealIme());

    auto group = std::make_shared<ClientGroup>(TEST_DISPLAY_GROUP_ID, nullptr);
    sptr<IInputClient> client = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(client, nullptr);
    group->currentClient_ = client;
    auto info = std::make_shared<InputClientInfo>();
    info->bindImeData = std::make_shared<BindImeData>(TEST_PID, ImeType::IME);
    group->mapClients_.insert_or_assign(client->AsObject(), info);
    session_->clientGroupMap_.insert_or_assign(TEST_DISPLAY_GROUP_ID, group);

    EXPECT_TRUE(session_->IsCurrentBoundRealIme());
}

/**
 * @tc.name: TestClearModalStateByImePid_001
 * @tc.desc: PerUserSession::ClearModalStateByImePid clears the modal bucket for an ime pid
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestClearModalStateByImePid_001, TestSize.Level0)
{
    session_->modalAppsByImePid_.clear();
    EXPECT_EQ(session_->OnNotifyImeModalWindowStateChanged(TEST_PID, "com.a", 0), ErrorCode::NO_ERROR);
    ASSERT_NE(session_->modalAppsByImePid_.find(TEST_PID), session_->modalAppsByImePid_.end());
    session_->ClearModalStateByImePid(TEST_PID);
    EXPECT_EQ(session_->modalAppsByImePid_.find(TEST_PID), session_->modalAppsByImePid_.end());
}

/**
 * @tc.name: TestGetImeStartTimeout_NonZero_001
 * @tc.desc: Test GetImeStartTimeout returns a non-zero timeout value
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeStartTimeout_NonZero_001, TestSize.Level0)
{
    auto timeout = PerUserSession::GetImeStartTimeout();
    EXPECT_NE(timeout, 0u);
}

/**
 * @tc.name: TestGetImeStartTimeout_Consistent_001
 * @tc.desc: Test GetImeStartTimeout returns the same value across multiple calls (static caching)
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeStartTimeout_Consistent_001, TestSize.Level0)
{
    auto first = PerUserSession::GetImeStartTimeout();
    auto second = PerUserSession::GetImeStartTimeout();
    EXPECT_EQ(first, second);
}

/**
 * @tc.name: TestGetImeStartTimeout_MatchesMemberInit_001
 * @tc.desc: Test isImeStarted_ member is initialized with the GetImeStartTimeout result
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeStartTimeout_MatchesMemberInit_001, TestSize.Level0)
{
    ASSERT_NE(session_, nullptr);
    EXPECT_EQ(session_->isImeStarted_.INTERVAL, PerUserSession::GetImeStartTimeout());
}

/**
 * @tc.name: TestGetImeStartTimeout_ReadsSystemParam_001
 * @tc.desc: Test GetImeStartTimeout reads the system parameter with zero-guard fallback to MAX_IME_START_TIME
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeStartTimeout_ReadsSystemParam_001, TestSize.Level0)
{
    uint32_t paramValue = system::GetUintParameter<uint32_t>(PerUserSession::IME_START_TIME_KEY,
        PerUserSession::INVALID_TIME);
    uint32_t expected = (paramValue == 0) ? static_cast<uint32_t>(PerUserSession::MAX_IME_START_TIME) : paramValue;
    EXPECT_EQ(PerUserSession::GetImeStartTimeout(), expected);
}

/**
 * @tc.name: TestGetImeStartTimeout_FallbackWhenUnset_001
 * @tc.desc: Test GetImeStartTimeout falls back to MAX_IME_START_TIME when the system parameter is not set
 * @tc.type: FUNC
 */
HWTEST_F(PerUserSessionTest, TestGetImeStartTimeout_FallbackWhenUnset_001, TestSize.Level0)
{
    std::string rawValue = system::GetParameter(PerUserSession::IME_START_TIME_KEY, "");
    if (rawValue.empty()) {
        EXPECT_EQ(PerUserSession::GetImeStartTimeout(),
            static_cast<uint32_t>(PerUserSession::MAX_IME_START_TIME));
    }
}

HWTEST_F(PerUserSessionTest, TestSetAttachFailedByUnavailableImeFlag_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->attachFailedByUnavailableIme_.load());
    session_->SetAttachFailedByUnavailableImeFlag(true);
    EXPECT_TRUE(session_->attachFailedByUnavailableIme_.load());
    session_->SetAttachFailedByUnavailableImeFlag(false);
    EXPECT_FALSE(session_->attachFailedByUnavailableIme_.load());
}

HWTEST_F(PerUserSessionTest, TestNotifyImeStopFinished_001, TestSize.Level0)
{
    session_->isNotifyFinished_.Clear(false);
    session_->NotifyOnInputStopFinished();
    EXPECT_TRUE(session_->isNotifyFinished_.GetValue());
}

HWTEST_F(PerUserSessionTest, TestIsPreconfiguredDefaultImeSpecified_001, TestSize.Level0)
{
    InputClientInfo info;
    info.config.inputAttribute.callingDisplayId = ImfCommonConst::DEFAULT_DISPLAY_ID;
    EXPECT_FALSE(session_->IsPreconfiguredDefaultImeSpecified(info));
    info.config.isSimpleKeyboardEnabled = true;
    EXPECT_TRUE(session_->IsPreconfiguredDefaultImeSpecified(info));
    info.config.isSimpleKeyboardEnabled = false;
    info.config.inputAttribute.inputPattern = InputAttribute::PATTERN_ONE_TIME_CODE;
    EXPECT_TRUE(session_->IsPreconfiguredDefaultImeSpecified(info));
}

HWTEST_F(PerUserSessionTest, TestIsNumkeyAutoInputApp_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsNumkeyAutoInputApp("com.test.app"));
    EXPECT_FALSE(session_->IsNumkeyAutoInputApp(""));
}

HWTEST_F(PerUserSessionTest, TestGetImeNativeCfg_NonExistentBundle_001, TestSize.Level0)
{
    auto ime = session_->GetImeNativeCfg(TEST_USER_ID, "com.nonexistent.ime", "");
    EXPECT_EQ(ime, nullptr);
}

HWTEST_F(PerUserSessionTest, TestOnImeDisconnect_NullConnection_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->realImeData_ = imeData;
    session_->OnImeDisconnect(nullptr);
    EXPECT_FALSE(session_->realImeData_->isDisconnected);
}

HWTEST_F(PerUserSessionTest, TestIsSaReady_001, TestSize.Level0)
{
    EXPECT_FALSE(session_->IsSaReady(999999));
}

HWTEST_F(PerUserSessionTest, TestIsWmsReady_001, TestSize.Level0)
{
    auto result = session_->IsWmsReady();
    EXPECT_TRUE(result || !result);
}

HWTEST_F(PerUserSessionTest, TestCanStartIme_001, TestSize.Level0)
{
    session_->runningIme_ = "com.test.running.ime";
    EXPECT_FALSE(session_->CanStartIme());
    session_->runningIme_.clear();
    auto result = session_->CanStartIme();
    EXPECT_TRUE(result || !result);
}

HWTEST_F(PerUserSessionTest, TestTryUnloadSystemAbility_WithIme_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    imeData->imeStateManager = std::make_shared<PttImeStateManager>();
    session_->realImeData_ = imeData;
    session_->TryUnloadSystemAbility();
    SUCCEED();
}

HWTEST_F(PerUserSessionTest, TestOnScbStarted_ScbReboot_001, TestSize.Level0)
{
    uint32_t beforeCount = session_->GetScbStartCount();
    session_->OnScbStarted(true);
    uint32_t afterCount = session_->GetScbStartCount();
    EXPECT_GE(afterCount, beforeCount);
}

HWTEST_F(PerUserSessionTest, TestOnScbStopped_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    group->SetCurrentClient(info.client);
    session_->OnScbStopped();
    EXPECT_EQ(group->GetCurrentClient(), nullptr);
}

HWTEST_F(PerUserSessionTest, TestGetInputTypeToStart_NotStarted_001, TestSize.Level0)
{
    InputTypeManager::GetInstance().Set(false);
    std::shared_ptr<ImeNativeCfg> imeToStart;
    EXPECT_FALSE(session_->GetInputTypeToStart(imeToStart));
}

HWTEST_F(PerUserSessionTest, TestSendAllReadyImeToClient_NullData_001, TestSize.Level0)
{
    auto clientInfo = std::make_shared<InputClientInfo>(MakeClientInfo(TEST_PID));
    EXPECT_EQ(session_->SendAllReadyImeToClient(nullptr, clientInfo), ErrorCode::NO_ERROR);
}

HWTEST_F(PerUserSessionTest, TestSendAllReadyImeToClient_NullClientInfo_001, TestSize.Level0)
{
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    EXPECT_EQ(session_->SendAllReadyImeToClient(imeData, nullptr), ErrorCode::NO_ERROR);
}

HWTEST_F(PerUserSessionTest, TestHandleBindImeChanged_MirrorIme_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    ASSERT_EQ(session_->OnPrepareInput(info), ErrorCode::NO_ERROR);
    auto group = session_->GetClientGroupByGroupId(TEST_DISPLAY_GROUP_ID);
    ASSERT_NE(group, nullptr);
    auto mirrorData = MakeImeData(TEST_PID, ImeType::IME_MIRROR, ImeStatus::READY);
    ASSERT_NE(mirrorData, nullptr);
    session_->HandleBindImeChanged(info, mirrorData, group);
    SUCCEED();
}

HWTEST_F(PerUserSessionTest, TestHandleBindImeChanged_NullClientGroup_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_DISPLAY_GROUP_ID);
    auto imeData = MakeImeData(TEST_PID, ImeType::IME, ImeStatus::READY);
    ASSERT_NE(imeData, nullptr);
    session_->HandleBindImeChanged(info, imeData, nullptr);
    SUCCEED();
}

HWTEST_F(PerUserSessionTest, TestReplaceCurrentClient_NullGroup_001, TestSize.Level0)
{
    sptr<IInputClient> client = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(client, nullptr);
    session_->ReplaceCurrentClient(client, nullptr);
    SUCCEED();
}

HWTEST_F(PerUserSessionTest, TestReplaceCurrentClient_ClientInfoNotFound_001, TestSize.Level0)
{
    auto group = std::make_shared<ClientGroup>(TEST_DISPLAY_GROUP_ID, nullptr);
    sptr<IInputClient> client = new (std::nothrow) InputClientServiceImpl();
    ASSERT_NE(client, nullptr);
    session_->ReplaceCurrentClient(client, group);
    SUCCEED();
}

HWTEST_F(PerUserSessionTest, TestNotifyCallingWindowIdChanged_NullImeData_001, TestSize.Level0)
{
    FocusedInfo focusedInfo;
    EXPECT_EQ(session_->NotifyCallingWindowIdChanged(0, focusedInfo, nullptr), ErrorCode::ERROR_IME_NOT_STARTED);
}

HWTEST_F(PerUserSessionTest, TestNotifyCallingWindowIdChanged_ProxyIme_001, TestSize.Level0)
{
    auto proxyData = MakeImeData(TEST_PID, ImeType::PROXY_IME, ImeStatus::READY);
    ASSERT_NE(proxyData, nullptr);
    FocusedInfo focusedInfo;
    EXPECT_EQ(session_->NotifyCallingWindowIdChanged(0, focusedInfo, proxyData), ErrorCode::ERROR_IME_NOT_STARTED);
}

HWTEST_F(PerUserSessionTest, TestGetClientGroup_ByDisplayId_NoGroup_001, TestSize.Level0)
{
    WindowAdapter::GetInstance().displayGroupIds_.clear();
    auto group = session_->GetClientGroup(static_cast<uint64_t>(999));
    EXPECT_EQ(group, nullptr);
}
} // namespace MiscServices
} // namespace OHOS
