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
#include "input_client_service_impl.h"
#include "tdd_util.h"

using namespace testing::ext;
namespace OHOS::MiscServices {
constexpr int32_t TEST_USER_ID = 100;
constexpr pid_t TEST_PID = 1234;
constexpr uint32_t TEST_WINDOW_ID = 100;

class BackgroundClientManagerTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
        TddUtil::StorageSelfTokenID();
        TddUtil::SetTestTokenID(TddUtil::AllocTestTokenID(true, "ohos.inputMethod.test"));
    }
    static void TearDownTestCase(void) { TddUtil::RestoreSelfTokenID(); }
    void SetUp() override { BackgroundClientManager::GetInstance().Clear(); }
    void TearDown() override { BackgroundClientManager::GetInstance().Clear(); }

    static BackgroundClientInfo MakeClientInfo(pid_t pid, uint32_t windowId)
    {
        BackgroundClientInfo info;
        info.pid = pid;
        info.userId = TEST_USER_ID;
        info.windowId = windowId;
        info.client = new (std::nothrow) InputClientServiceImpl();
        return info;
    }
};

HWTEST_F(BackgroundClientManagerTest, AddClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    auto ret = BackgroundClientManager::GetInstance().AddClient(info);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundClientManagerTest, AddClient_DuplicatePid_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto info2 = MakeClientInfo(TEST_PID, 200);
    info2.windowId = 200;
    auto ret = BackgroundClientManager::GetInstance().AddClient(info2);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(client->windowId, 200u);
}

HWTEST_F(BackgroundClientManagerTest, RemoveClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto ret = BackgroundClientManager::GetInstance().RemoveClient(TEST_PID);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, RemoveClient_NotExist_001, TestSize.Level0)
{
    auto ret = BackgroundClientManager::GetInstance().RemoveClient(9999);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

HWTEST_F(BackgroundClientManagerTest, GetClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(client->pid, TEST_PID);
    EXPECT_EQ(client->windowId, TEST_WINDOW_ID);
    EXPECT_EQ(client->userId, TEST_USER_ID);
}

HWTEST_F(BackgroundClientManagerTest, GetClient_NotExist_001, TestSize.Level0)
{
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, 9999);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, GetClient_WrongUserId_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto client = BackgroundClientManager::GetInstance().GetClient(999, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, GetClientByWindowId_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto client = BackgroundClientManager::GetInstance().GetClientByWindowId(TEST_USER_ID, TEST_WINDOW_ID);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(client->pid, TEST_PID);
}

HWTEST_F(BackgroundClientManagerTest, GetClientByWindowId_NotExist_001, TestSize.Level0)
{
    auto client = BackgroundClientManager::GetInstance().GetClientByWindowId(TEST_USER_ID, 9999);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, GetClientByWindowId_WrongUserId_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto client = BackgroundClientManager::GetInstance().GetClientByWindowId(999, TEST_WINDOW_ID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, Clear_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundClientManager::GetInstance().Clear();
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, AddClient_NullClient_001, TestSize.Level0)
{
    BackgroundClientInfo info;
    info.pid = TEST_PID;
    info.userId = TEST_USER_ID;
    info.client = nullptr;
    auto ret = BackgroundClientManager::GetInstance().AddClient(info);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

HWTEST_F(BackgroundClientManagerTest, RemoveClient_EmptyUserMap_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundClientManager::GetInstance().RemoveClient(TEST_PID);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
    auto clientByWindow = BackgroundClientManager::GetInstance().GetClientByWindowId(TEST_USER_ID, TEST_WINDOW_ID);
    EXPECT_EQ(clientByWindow, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, AddClient_MultiUser_001, TestSize.Level0)
{
    auto info1 = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    info1.userId = TEST_USER_ID;
    BackgroundClientManager::GetInstance().AddClient(info1);
    auto info2 = MakeClientInfo(5678, 200);
    info2.userId = 200;
    info2.windowId = 200;
    BackgroundClientManager::GetInstance().AddClient(info2);
    auto client1 = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    auto client2 = BackgroundClientManager::GetInstance().GetClient(200, 5678);
    ASSERT_NE(client1, nullptr);
    ASSERT_NE(client2, nullptr);
    EXPECT_NE(client1, client2);
}

HWTEST_F(BackgroundClientManagerTest, OnClientDied_NullRemote_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    sptr<IInputClient> nullRemote = nullptr;
    BackgroundClientManager::GetInstance().OnClientDied(TEST_PID, nullRemote);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    ASSERT_NE(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, OnClientDied_WrongClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    auto wrongClient = sptr<IInputClient>(new (std::nothrow) InputClientServiceImpl());
    BackgroundClientManager::GetInstance().OnClientDied(TEST_PID, wrongClient);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    ASSERT_NE(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, OnClientDied_CorrectClient_001, TestSize.Level0)
{
    auto info = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info);
    BackgroundClientManager::GetInstance().OnClientDied(TEST_PID, info.client);
    auto client = BackgroundClientManager::GetInstance().GetClient(TEST_USER_ID, TEST_PID);
    EXPECT_EQ(client, nullptr);
}

HWTEST_F(BackgroundClientManagerTest, GetClientByWindowId_MultiClientSameUser_001, TestSize.Level0)
{
    auto info1 = MakeClientInfo(TEST_PID, TEST_WINDOW_ID);
    BackgroundClientManager::GetInstance().AddClient(info1);
    auto info2 = MakeClientInfo(5678, 200);
    info2.windowId = 200;
    BackgroundClientManager::GetInstance().AddClient(info2);
    auto client = BackgroundClientManager::GetInstance().GetClientByWindowId(TEST_USER_ID, 200);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(client->pid, 5678);
}
} // namespace OHOS::MiscServices
