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

#include "pushtotalkmanager_fuzzer.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <new>

#include "../../unittest/cpp_test/mock/push_to_talk_test_env.h"
#include "event_runner.h"
#include "global.h"
#include "ime_info_inquirer.h"
#include "input_death_recipient.h"
#include "push_to_talk_manager.h"
#include "user_session_manager.h"

namespace OHOS {
namespace MiscServices {
// The session fixture has no system ability dependencies.
bool PerUserSession::IsSaReady(int32_t)
{
    return false;
}
} // namespace MiscServices

using namespace MiscServices;
namespace {
using MMI::KeyEvent;

constexpr int32_t MAX_EVENT_COUNT = 6;
constexpr uint32_t LONG_PRESS_DELAY_MS = 60000;
constexpr uint64_t CLIENT_GROUP_ID = 1;
constexpr pid_t TEST_IME_PID = 101;
const KeyboardEventInfo SPACE_DOWN { KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE } };
const KeyboardEventInfo SPACE_UP { KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_UP, {} };

sptr<IRemoteObject> InstallFuzzSession()
{
    const sptr<PttTestClient> client = new (std::nothrow) PttTestClient();
    const sptr<InputDeathRecipient> recipient = new (std::nothrow) InputDeathRecipient();
    if (client == nullptr || recipient == nullptr) {
        return nullptr;
    }

    auto session = std::make_shared<PerUserSession>(PTT_UNIT_TEST_USER_ID, nullptr);
    InputClientInfo info;
    info.userID = PTT_UNIT_TEST_USER_ID;
    info.client = client;
    info.channel = client->AsObject();
    info.deathRecipient = recipient;
    info.clientGroupId = CLIENT_GROUP_ID;
    info.state = ClientState::ACTIVE;
    info.bindImeData = std::make_shared<BindImeData>(TEST_IME_PID, ImeType::IME);
    if (info.channel == nullptr || session->OnPrepareInput(info) != ErrorCode::NO_ERROR) {
        return nullptr;
    }
    auto group = session->GetClientGroupByGroupId(CLIENT_GROUP_ID);
    if (group == nullptr) {
        return nullptr;
    }
    group->SetCurrentClient(client);

    auto &sessions = UserSessionManager::GetInstance();
    std::lock_guard<std::mutex> lock(sessions.userSessionsLock_);
    if (!sessions.userSessions_.emplace(PTT_UNIT_TEST_USER_ID, session).second) {
        return nullptr;
    }
    return info.channel;
}

void ExerciseKeyEvents(PushToTalkManager &manager, FuzzedDataProvider &provider)
{
    static const KeyboardEventInfo events[] = {
        SPACE_DOWN,
        SPACE_UP,
        {KeyEvent::KEYCODE_A,      KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_A }                         },
        { KeyEvent::KEYCODE_SPACE, KeyEvent::KEY_ACTION_DOWN, { KeyEvent::KEYCODE_SPACE, KeyEvent::KEYCODE_A }},
    };
    manager.HandleKeyEvent(SPACE_DOWN);
    const int32_t eventCount = provider.ConsumeIntegralInRange<int32_t>(0, MAX_EVENT_COUNT);
    for (int32_t index = 0; index < eventCount && provider.remaining_bytes() != 0; ++index) {
        manager.HandleKeyEvent(provider.PickValueInArray(events));
    }
    manager.HandleKeyEvent(SPACE_UP);
}
} // namespace

void FuzzPushToTalkManager(FuzzedDataProvider &provider)
{
    auto runner = AppExecFwk::EventRunner::Create(false, AppExecFwk::Mode::NO_WAIT);
    if (runner == nullptr) {
        return;
    }
    const auto channel = InstallFuzzSession();
    if (channel == nullptr) {
        return;
    }

    auto &state = GetPttTestState();
    state = {};
    auto &config = ImeInfoInquirer::GetInstance().systemConfig_;
    const auto savedConfig = config;
    config.pushToTalkLongPressMs = provider.ConsumeBool() ? LONG_PRESS_DELAY_MS : 0;
    config.enablePushToTalk = provider.ConsumeBool();
    // The one-time dialog is covered by the unit test. Exercise its repeatable guards here.
    config.pushToTalkDialogAbilityName.clear();
    if (provider.ConsumeBool()) {
        state.currentIme = std::make_shared<Property>();
        state.currentIme->name = "com.test.ptt.ime";
    }
    state.isSystemIme = provider.ConsumeBool();

    auto handler = std::make_shared<AppExecFwk::EventHandler>(runner);
    auto manager = std::make_shared<PushToTalkManager>(
        [handler]() {
            return handler;
        },
        nullptr);
    manager->SetKeyEventMonitorReady(provider.ConsumeBool());
    manager->IsReady();

    manager->IsGestureAvailable(PTT_UNIT_TEST_USER_ID, channel);
    manager->IsGestureAvailable(PTT_UNIT_TEST_USER_ID, nullptr);
    manager->IsGestureAvailable(PTT_UNIT_MISSING_USER_ID, channel);
    manager->StartDialogAbility(PTT_UNIT_TEST_USER_ID);

    ExerciseKeyEvents(*manager, provider);
    runner->Run();
    handler->RemoveAllEvents();

    UserSessionManager::GetInstance().RemoveUserSession(PTT_UNIT_TEST_USER_ID);
    config = savedConfig;
    state = {};
    GetPttDialogTestState() = {};
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzPushToTalkManager(provider);
    return 0;
}
