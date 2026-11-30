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

#include "background_client_manager.h"
#include "background_edit_handler.h"
#include "input_client_service_impl.h"
#include "mock_window_adapter.h"
#include "tdd_util.h"
#include "window_adapter.h"

using namespace testing::ext;
namespace OHOS::MiscServices {
constexpr int32_t TEST_USER_ID = 100;
constexpr pid_t TEST_PID = 1234;
constexpr uint32_t TEST_WINDOW_ID = 100;

class BackgroundEditHandlerTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        TddUtil::StorageSelfTokenID();
        TddUtil::SetTestTokenID(TddUtil::AllocTestTokenID(true, "ohos.inputMethod.test"));
    }
    static void TearDownTestCase(void) { TddUtil::RestoreSelfTokenID(); }
    void SetUp() override
    {
        BackgroundClientManager::GetInstance().Clear();
        SetMockWindowAdapter(true, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, false);
    }
    void TearDown() override
    {
        BackgroundClientManager::GetInstance().Clear();
        SetMockWindowAdapter(true, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, false);
    }

    static void AddTestClient(pid_t pid, uint32_t windowId)
    {
        BackgroundClientInfo info;
        info.pid = pid;
        info.userId = TEST_USER_ID;
        info.windowId = windowId;
        info.client = new (std::nothrow) InputClientServiceImpl();
        BackgroundClientManager::GetInstance().AddClient(info);
    }
};

HWTEST_F(BackgroundEditHandlerTest, PromoteForeground_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto ret = BackgroundEditHandler::GetInstance().PromoteForeground(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundEditHandlerTest, PromoteForeground_ClientNotFound_001, TestSize.Level0)
{
    auto ret = BackgroundEditHandler::GetInstance().PromoteForeground(TEST_USER_ID, 9999, TEST_WINDOW_ID);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

HWTEST_F(BackgroundEditHandlerTest, PromoteForeground_WindowIdMismatch_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto ret = BackgroundEditHandler::GetInstance().PromoteForeground(TEST_USER_ID, TEST_PID, 9999);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

HWTEST_F(BackgroundEditHandlerTest, HandleAttach_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleAttach(TEST_USER_ID, TEST_PID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, HandleAttach_NotExist_001, TestSize.Level0)
{
    BackgroundEditHandler::GetInstance().HandleAttach(TEST_USER_ID, 9999);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, 9999);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, HandleReleaseInput_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleReleaseInput(TEST_USER_ID, TEST_PID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, HandleReleaseInput_NotExist_001, TestSize.Level0)
{
    BackgroundEditHandler::GetInstance().HandleReleaseInput(TEST_USER_ID, 9999);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, 9999);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_TRUE(result);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_NotExist_001, TestSize.Level0)
{
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, 9999);
    EXPECT_FALSE(result);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto ret = BackgroundEditHandler::GetInstance().InjectText(TEST_USER_ID, TEST_WINDOW_ID, "test");
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_ClientNotFound_001, TestSize.Level0)
{
    auto ret = BackgroundEditHandler::GetInstance().InjectText(TEST_USER_ID, 9999, "test");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_WrongUserId_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto ret = BackgroundEditHandler::GetInstance().InjectText(999, TEST_WINDOW_ID, "test");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

HWTEST_F(BackgroundEditHandlerTest, DetachBackground_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().DetachBackground(TEST_USER_ID, TEST_PID, true);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, DetachBackground_NotExist_001, TestSize.Level0)
{
    BackgroundEditHandler::GetInstance().DetachBackground(TEST_USER_ID, 9999, false);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, 9999);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, StartPromoteTimeoutTask_NoHandler_001, TestSize.Level0)
{
    BackgroundEditHandler::SetEventHandler(nullptr);
    BackgroundEditHandler::GetInstance().StartPromoteTimeoutTask(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    EXPECT_EQ(BackgroundEditHandler::eventHandler_, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackgroundInner_NullClient_001, TestSize.Level0)
{
    auto ret = BackgroundEditHandler::GetInstance().AttachBackground(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

HWTEST_F(BackgroundEditHandlerTest, DetachBackground_ClientNullInInfo_001, TestSize.Level0)
{
    BackgroundClientInfo info;
    info.pid = TEST_PID;
    info.userId = TEST_USER_ID;
    info.windowId = TEST_WINDOW_ID;
    info.client = nullptr;
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundEditHandler::GetInstance().DetachBackground(TEST_USER_ID, TEST_PID, true);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, HandleRequestHideInput_NotExist_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleRequestHideInput(TEST_USER_ID, 9999, 9999);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, HandleReleaseInput_RemovesClient_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleReleaseInput(TEST_USER_ID, TEST_PID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnPromoteTimeout_NotExist_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().OnPromoteTimeout(TEST_USER_ID, 9999, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnPromoteTimeout_WindowIdMismatch_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().OnPromoteTimeout(TEST_USER_ID, TEST_PID, 9999);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    ASSERT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnPromoteTimeout_Success_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().OnPromoteTimeout(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_Empty_001, TestSize.Level0)
{
    std::vector<sptr<OHOS::Rosen::WindowVisibilityInfo>> emptyInfo;
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, emptyInfo);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_NullInfo_001, TestSize.Level0)
{
    std::vector<sptr<OHOS::Rosen::WindowVisibilityInfo>> infos;
    infos.push_back(nullptr);
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, infos);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, StopPromoteTimeoutTask_NoHandler_001, TestSize.Level0)
{
    BackgroundEditHandler::SetEventHandler(nullptr);
    BackgroundEditHandler::GetInstance().StopPromoteTimeoutTask(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    EXPECT_EQ(BackgroundEditHandler::eventHandler_, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_NullClient_001, TestSize.Level0)
{
    auto ret = BackgroundEditHandler::GetInstance().AttachBackground(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

HWTEST_F(BackgroundEditHandlerTest, HandleRequestHideInput_FoundByWindowId_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleRequestHideInput(TEST_USER_ID, 9999, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_WindowNotExist_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, TEST_WINDOW_ID, 1, ErrorCode::ERROR_CLIENT_NOT_FOUND, false);
    auto ret = BackgroundEditHandler::GetInstance().InjectText(TEST_USER_ID, TEST_WINDOW_ID, "test");
    EXPECT_EQ(ret, ErrorCode::ERROR_WINDOW_NOT_EXIST);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_ClientNullInInfo_001, TestSize.Level0)
{
    BackgroundClientInfo info;
    info.pid = TEST_PID;
    info.userId = TEST_USER_ID;
    info.windowId = TEST_WINDOW_ID;
    info.client = nullptr;
    auto clientInfo = std::make_shared<BackgroundClientInfo>(info);
    BackgroundClientManager::GetInstance().clients_[TEST_USER_ID][TEST_PID] = clientInfo;
    auto ret = BackgroundEditHandler::GetInstance().InjectText(TEST_USER_ID, TEST_WINDOW_ID, "test");
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

HWTEST_F(BackgroundEditHandlerTest, OnPromoteTimeout_ClientNullInInfo_001, TestSize.Level0)
{
    BackgroundClientInfo info;
    info.pid = TEST_PID;
    info.userId = TEST_USER_ID;
    info.windowId = TEST_WINDOW_ID;
    info.client = nullptr;
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundEditHandler::GetInstance().OnPromoteTimeout(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, MakePromoteTaskName_001, TestSize.Level0)
{
    auto name = BackgroundEditHandler::MakePromoteTaskName(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    EXPECT_FALSE(name.empty());
    EXPECT_NE(name.find("100"), std::string::npos);
    EXPECT_NE(name.find("1234"), std::string::npos);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_Success_001, TestSize.Level0)
{
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackground(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto clientInfo = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(clientInfo, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_GetWindowFailed_001, TestSize.Level0)
{
    SetMockWindowAdapter(false, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, false);
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_MultiWindow_001, TestSize.Level0)
{
    SetMockWindowAdapter(true, TEST_WINDOW_ID, 2, ErrorCode::NO_ERROR, false);
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::ERROR_OPERATION_NOT_ALLOWED);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_WindowIdMismatch_001, TestSize.Level0)
{
    SetMockWindowAdapter(true, 9999, 1, ErrorCode::NO_ERROR, false);
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_WindowIdMismatch_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, 9999, 1, ErrorCode::NO_ERROR, false);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_FALSE(result);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, InjectText_MultiWindow_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, true);
    auto ret = BackgroundEditHandler::GetInstance().InjectText(TEST_USER_ID, TEST_WINDOW_ID, "test");
    EXPECT_EQ(ret, ErrorCode::ERROR_WINDOW_NOT_SUPPORT_THIS_OPERATION);
}

HWTEST_F(BackgroundEditHandlerTest, StopPromoteTimeoutTask_WithHandler_001, TestSize.Level0)
{
    auto handler = std::make_shared<AppExecFwk::EventHandler>();
    BackgroundEditHandler::SetEventHandler(handler);
    BackgroundEditHandler::GetInstance().StartPromoteTimeoutTask(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().StopPromoteTimeoutTask(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    handler->RemoveAllEvents();
    EXPECT_NE(BackgroundEditHandler::eventHandler_, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_MultiWindowDeactivate_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, TEST_WINDOW_ID, 2, ErrorCode::NO_ERROR, false);
    auto visInfo = sptr<Rosen::WindowVisibilityInfo>(new Rosen::WindowVisibilityInfo());
    visInfo->pid_ = TEST_PID;
    std::vector<sptr<Rosen::WindowVisibilityInfo>> infos;
    infos.push_back(visInfo);
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, infos);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_SingleWindowSkip_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto visInfo = sptr<Rosen::WindowVisibilityInfo>(new Rosen::WindowVisibilityInfo());
    visInfo->pid_ = TEST_PID;
    std::vector<sptr<Rosen::WindowVisibilityInfo>> infos;
    infos.push_back(visInfo);
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, infos);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_WindowIdNegative_001, TestSize.Level0)
{
    SetMockWindowAdapter(true, -1, 1, ErrorCode::NO_ERROR, false);
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::ERROR_WINDOW_MANAGER);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_DefaultWindowId_001, TestSize.Level0)
{
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, WindowAdapter::DEFAULT_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundEditHandlerTest, HandleRequestHideInput_NullClientFoundByWindowId_001, TestSize.Level0)
{
    BackgroundClientInfo info;
    info.pid = TEST_PID;
    info.userId = TEST_USER_ID;
    info.windowId = TEST_WINDOW_ID;
    info.client = nullptr;
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundEditHandler::GetInstance().HandleRequestHideInput(TEST_USER_ID, 9999, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_GetWindowFailed_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(false, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, false);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_FALSE(result);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_WindowIdNegative_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, -1, 1, ErrorCode::NO_ERROR, false);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_FALSE(result);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_ClientNotFound_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    auto visInfo = sptr<Rosen::WindowVisibilityInfo>(new Rosen::WindowVisibilityInfo());
    visInfo->pid_ = 9999;
    std::vector<sptr<Rosen::WindowVisibilityInfo>> infos;
    infos.push_back(visInfo);
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, infos);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, OnWindowVisibilityChanged_GetWindowFailed_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(false, TEST_WINDOW_ID, 1, ErrorCode::NO_ERROR, false);
    auto visInfo = sptr<Rosen::WindowVisibilityInfo>(new Rosen::WindowVisibilityInfo());
    visInfo->pid_ = TEST_PID;
    std::vector<sptr<Rosen::WindowVisibilityInfo>> infos;
    infos.push_back(visInfo);
    BackgroundEditHandler::GetInstance().OnWindowVisibilityChanged(TEST_USER_ID, infos);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_NE(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, AttachBackground_WindowInfoNull_001, TestSize.Level0)
{
    SetMockWindowAdapter(true, -999, 1, ErrorCode::NO_ERROR, false);
    auto client = sptr<IInputClient>(new InputClientServiceImpl());
    auto ret = BackgroundEditHandler::GetInstance().AttachBackgroundInner(
        TEST_USER_ID, TEST_WINDOW_ID, TEST_PID, client);
    EXPECT_EQ(ret, ErrorCode::ERROR_WINDOW_MANAGER);
}

HWTEST_F(BackgroundEditHandlerTest, HandleRequestHideInput_FoundByPid_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    BackgroundEditHandler::GetInstance().HandleRequestHideInput(TEST_USER_ID, TEST_PID, TEST_WINDOW_ID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_MultiWindow_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, TEST_WINDOW_ID, 2, ErrorCode::NO_ERROR, false);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_FALSE(result);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundEditHandlerTest, IsTriggerAttach_WindowInfoNull_001, TestSize.Level0)
{
    AddTestClient(TEST_PID, TEST_WINDOW_ID);
    SetMockWindowAdapter(true, -999, 1, ErrorCode::NO_ERROR, false);
    auto result = BackgroundEditHandler::GetInstance().IsTriggerAttach(TEST_USER_ID, TEST_PID);
    EXPECT_FALSE(result);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}
} // namespace OHOS::MiscServices
