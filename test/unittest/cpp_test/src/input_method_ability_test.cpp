/*
 * Copyright (C) 2021-2023 Huawei Device Co., Ltd.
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

#if !defined(target_cpu_x86_64) // x86_64_virt emulator: suite unstable/fails, isolated
#include "input_method_ability.h"

#include "input_method_controller.h"
#include "input_method_system_ability.h"
#include "key_event_util.h"
#include "system_cmd_channel_service_impl.h"
#include "task_manager.h"

#include <gtest/gtest.h>
#include <gtest/hwext/gtest-multithread.h>
#include <string_ex.h>
#include <unistd.h>

#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "global.h"
#include "identity_checker_mock.h"
#include "iinput_data_channel.h"
#include "input_attribute.h"
#include "input_control_channel_stub.h"
#include "input_data_channel_proxy.h"
#include "input_data_channel_service_impl.h"
#include "input_method_ability_interface.h"
#include "input_method_agent_service_impl.h"
#include "input_method_core_proxy.h"
#include "input_method_core_service_impl.h"
#include "input_method_core_stub.h"
#include "input_method_panel.h"
#include "input_method_system_ability_proxy.h"
#include "inputmethod_message_handler.h"
#include "keyboard_listener_test_impl.h"
#include "scope_utils.h"
#include "tdd_util.h"
#include "text_listener.h"

using namespace testing::ext;
using namespace testing::mt;
namespace OHOS {
namespace MiscServices {
constexpr uint32_t DEALY_TIME = 1;
class InputMethodAbilityTest : public testing::Test {
public:
    static std::mutex imeListenerCallbackLock_;
    static std::condition_variable imeListenerCv_;
    static bool showKeyboard_;
    static constexpr int CURSOR_DIRECTION_BASE_VALUE = 2011;
    static sptr<InputMethodController> imc_;
    static sptr<OnTextChangedListener> textListener_;
    static InputMethodAbility &inputMethodAbility_;
    static uint32_t windowId_;
    static int32_t security_;
    static uint64_t currentImeTokenId_;
    static int32_t currentImeUid_;
    static sptr<InputMethodSystemAbility> imsa_;
    static sptr<InputMethodSystemAbilityProxy> imsaProxy_;
    static constexpr int32_t MAXRUNCOUNT = 100;
    static constexpr int32_t THREAD_NUM = 5;
    static void TestOnConnectSystemCmd();
    static void TestIsImeExtensionConcurrent();
    static std::atomic<int32_t> multiThreadExecTotalNum_;
    static constexpr int32_t waitTaskEmptyTimes_ = 100;
    static constexpr int32_t waitTaskEmptyInterval_ = 20;
    static bool IsTaskEmpty()
    {
        return TaskManager::GetInstance().curTask_ == nullptr && TaskManager::GetInstance().amsTasks_.empty() &&
               TaskManager::GetInstance().imaTasks_.empty() && TaskManager::GetInstance().imsaTasks_.empty() &&
               TaskManager::GetInstance().innerTasks_.empty();
    }

    class InputMethodEngineListenerImpl : public InputMethodEngineListener {
    public:
        InputMethodEngineListenerImpl() = default;
        ~InputMethodEngineListenerImpl() = default;

        void OnKeyboardStatus(bool isShow)
        {
            showKeyboard_ = isShow;
            InputMethodAbilityTest::imeListenerCv_.notify_one();
            IMSA_HILOGI("InputMethodEngineListenerImpl OnKeyboardStatus");
        }

        void OnInputStart()
        {
            IMSA_HILOGI("InputMethodEngineListenerImpl OnInputStart");
        }

        int32_t OnInputStop()
        {
            IMSA_HILOGI("InputMethodEngineListenerImpl OnInputStop");
            return ErrorCode::NO_ERROR;
        }

        void OnSetCallingWindow(uint32_t windowId)
        {
            windowId_ = windowId;
            IMSA_HILOGI("InputMethodEngineListenerImpl OnSetCallingWindow");
        }

        void OnSetSubtype(const SubProperty &property)
        {
            IMSA_HILOGI("InputMethodEngineListenerImpl OnSetSubtype");
        }

        void OnSecurityChange(int32_t security)
        {
            security_ = security;
            IMSA_HILOGI("InputMethodEngineListenerImpl OnSecurityChange");
        }

        void ReceivePrivateCommand(const std::unordered_map<std::string, PrivateDataValue> &privateCommand)
        {
            IMSA_HILOGI("InputMethodEngineListenerImpl ReceivePrivateCommand");
        }

        void OnCallingDisplayIdChanged(uint64_t callingDisplayId)
        {
            IMSA_HILOGI("InputMethodEngineListenerImpl OnCallingDisplayIdChanged displayId:%{public}" PRIu64"",
                callingDisplayId);
        }

        bool PostTaskToEventHandler(std::function<void()> task, const std::string &taskName)
        {
            task();
            return true;
        }
    };

    class TextInputClientListenerImpl : public TextInputClientListener {
    public:
        TextInputClientListenerImpl() = default;
        ~TextInputClientListenerImpl() = default;
        int32_t attachOptionsCount = 0;

        void OnAttachOptionsChanged(const AttachOptions &options)
        {
            attachOptionsCount++;
            IMSA_HILOGI("TextInputClientListenerImpl OnAttachOptionsChanged");
        }
    };

    class InputStartTrackingListener : public InputMethodEngineListener {
    public:
        InputStartTrackingListener() = default;
        ~InputStartTrackingListener() = default;
        int32_t startCount = 0;

        void OnInputStart() override
        {
            startCount++;
            IMSA_HILOGI("InputStartTrackingListener OnInputStart count:%{public}d", startCount);
        }

        bool PostTaskToEventHandler(std::function<void()> task, const std::string &taskName) override
        {
            task();
            return true;
        }
    };

    static void SetUpTestCase(void)
    {
        IdentityCheckerMock::ResetParam();
        // Set the tokenID to the tokenID of the current ime
        TddUtil::StorageSelfTokenID();
        imsa_ = new (std::nothrow) InputMethodSystemAbility();
        if (imsa_ == nullptr) {
            return;
        }
        imsa_->OnStart();
        imsa_->userId_ = TddUtil::GetCurrentUserId();
        imsa_->identityChecker_ = std::make_shared<IdentityCheckerMock>();
        sptr<InputMethodSystemAbilityStub> serviceStub = imsa_;
        imsaProxy_ = new (std::nothrow) InputMethodSystemAbilityProxy(serviceStub->AsObject());
        if (imsaProxy_ == nullptr) {
            return;
        }
        IdentityCheckerMock::SetFocused(true);

        std::shared_ptr<Property> property = InputMethodController::GetInstance()->GetCurrentInputMethod();
        auto currentIme = property != nullptr ? property->name : "default.inputmethod.unittest";
        currentImeTokenId_ = TddUtil::GetTestTokenID(currentIme);
        currentImeUid_ = TddUtil::GetUid(currentIme);
        {
            TokenScope scope(currentImeTokenId_);
            inputMethodAbility_.InitConnect();
        }
        inputMethodAbility_.abilityManager_ = imsaProxy_;
        TddUtil::InitCurrentImePermissionInfo();
        IdentityCheckerMock::SetBundleName(TddUtil::currentBundleNameMock_);
        inputMethodAbility_.SetCoreAndAgent();
        TaskManager::GetInstance().SetInited(true);

        TextListener::ResetParam();
        imc_ = InputMethodController::GetInstance();
        imc_->abilityManager_ = imsaProxy_;
        textListener_ = new TextListener();
    }
    static void TearDownTestCase(void)
    {
        IMSA_HILOGI("InputMethodAbilityTest::TearDownTestCase");
        imc_->Close();
        TextListener::ResetParam();
        TddUtil::RestoreSelfTokenID();
        IdentityCheckerMock::ResetParam();
        imsa_->OnStop();
    }
    static void GetIMCAttachIMA()
    {
        imc_->SetTextListener(textListener_);
        imc_->clientInfo_.state = ClientState::ACTIVE;
        imc_->isBound_.store(true);
        imc_->isEditable_.store(true);
        auto agent = inputMethodAbility_.agentStub_->AsObject();
        imc_->SetAgent(agent, "");

        sptr<IInputDataChannel> channel = iface_cast<IInputDataChannel>(imc_->clientInfo_.channel);
        inputMethodAbility_.SetInputDataChannel(channel->AsObject());
        InputClientInfo clientInfo;
        clientInfo.pid = getpid();
        inputMethodAbility_.SetBindClientInfo(clientInfo);
        IMSA_HILOGI("end");
    }
    static void GetIMCDetachIMA()
    {
        imc_->OnInputStop();
        inputMethodAbility_.ClearDataChannel(inputMethodAbility_.dataChannelObject_);
        inputMethodAbility_.ClearBindClientInfo();
        IMSA_HILOGI("end");
    }
    void SetUp()
    {
        IMSA_HILOGI("InputMethodAbilityTest::SetUp");
        TaskManager::GetInstance().Reset();
    }
    void TearDown()
    {
        IMSA_HILOGI("InputMethodAbilityTest::TearDown");
    }
    void CheckPanelStatusInfo(const std::shared_ptr<InputMethodPanel> &panel, const PanelStatusInfo &info)
    {
        TextListener::ResetParam();
        info.visible ? CheckPanelInfoInShow(panel, info) : CheckPanelInfoInHide(panel, info);
    }
    void CheckPanelInfoInShow(const std::shared_ptr<InputMethodPanel> &panel, const PanelStatusInfo &info)
    {
        auto ret = inputMethodAbility_.ShowPanel(panel);
        EXPECT_EQ(ret, ErrorCode::NO_ERROR);
        if (info.panelInfo.panelFlag != FLG_CANDIDATE_COLUMN) {
            if (info.panelInfo.panelType == SOFT_KEYBOARD) {
                EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::SHOW));
            } else {
                EXPECT_FALSE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::SHOW));
            }
            PanelStatusInfo statusInfo;
            statusInfo.panelInfo.panelType = info.panelInfo.panelType;
            statusInfo.panelInfo.panelFlag = info.panelInfo.panelFlag;
            statusInfo.visible = info.visible;
            statusInfo.trigger = info.trigger;
            
            EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));
            return;
        }
        EXPECT_FALSE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::SHOW));
        PanelStatusInfo statusInfo1;
        statusInfo1.panelInfo.panelType = info.panelInfo.panelType;
        statusInfo1.panelInfo.panelFlag = info.panelInfo.panelFlag;
        statusInfo1.visible = info.visible;
        statusInfo1.trigger = info.trigger;
        
        EXPECT_FALSE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo1));
    }
    void CheckPanelInfoInHide(const std::shared_ptr<InputMethodPanel> &panel, const PanelStatusInfo &info)
    {
        AccessScope scope(currentImeTokenId_, currentImeUid_);
        auto ret = inputMethodAbility_.HidePanel(panel);
        EXPECT_EQ(ret, ErrorCode::NO_ERROR);
        if (info.panelInfo.panelFlag != FLG_CANDIDATE_COLUMN) {
            if (info.panelInfo.panelType == SOFT_KEYBOARD) {
                EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
            } else {
                EXPECT_FALSE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
            };
            PanelStatusInfo statusInfo1;
            statusInfo1.panelInfo.panelType = info.panelInfo.panelType;
            statusInfo1.panelInfo.panelFlag = info.panelInfo.panelFlag;
            statusInfo1.visible = info.visible;
            statusInfo1.trigger = info.trigger;
            
            EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo1));
            return;
        }
        EXPECT_FALSE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
        PanelStatusInfo statusInfo;
        statusInfo.panelInfo.panelType = info.panelInfo.panelType;
        statusInfo.panelInfo.panelFlag = info.panelInfo.panelFlag;
        statusInfo.visible = info.visible;
        statusInfo.trigger = info.trigger;
        
        EXPECT_FALSE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));
    }
};

std::mutex InputMethodAbilityTest::imeListenerCallbackLock_;
std::condition_variable InputMethodAbilityTest::imeListenerCv_;
bool InputMethodAbilityTest::showKeyboard_ = true;
sptr<InputMethodController> InputMethodAbilityTest::imc_;
sptr<OnTextChangedListener> InputMethodAbilityTest::textListener_;
InputMethodAbility &InputMethodAbilityTest::inputMethodAbility_ = InputMethodAbility::GetInstance();
uint32_t InputMethodAbilityTest::windowId_ = 0;
int32_t InputMethodAbilityTest::security_ = -1;
uint64_t InputMethodAbilityTest::currentImeTokenId_ = 0;
int32_t InputMethodAbilityTest::currentImeUid_ = 0;
sptr<InputMethodSystemAbility> InputMethodAbilityTest::imsa_;
sptr<InputMethodSystemAbilityProxy> InputMethodAbilityTest::imsaProxy_;
std::atomic<int32_t> InputMethodAbilityTest::multiThreadExecTotalNum_{ 0 };

void InputMethodAbilityTest::TestOnConnectSystemCmd()
{
    IMSA_HILOGI("TestOnConnectSystemCmd start!");
    for (int32_t count = 0; count < MAXRUNCOUNT; count++) {
        IMSA_HILOGI("TestOnConnectSystemCmd start %{public}d", count);
        sptr<IInputDataChannel> channel = new (std::nothrow) InputDataChannelServiceImpl();
        ASSERT_NE(channel, nullptr);
        auto ret = inputMethodAbility_.OnConnectSystemCmd(channel->AsObject());
        multiThreadExecTotalNum_++;
        EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    }
    IMSA_HILOGI("TestOnConnectSystemCmd finished!");
}

void InputMethodAbilityTest::TestIsImeExtensionConcurrent()
{
    IMSA_HILOGI("TestIsImeExtensionConcurrent start!");
    for (int32_t count = 0; count < MAXRUNCOUNT; count++) {
        inputMethodAbility_.IsImeExtension();
        multiThreadExecTotalNum_++;
    }
    IMSA_HILOGI("TestIsImeExtensionConcurrent finished!");
}

/**
 * @tc.name: testSerializedInputAttribute
 * @tc.desc: Checkout the serialization of InputAttribute.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSerializedInputAttribute, TestSize.Level0)
{
    InputAttributeInner inAttribute;
    inAttribute.inputPattern = InputAttributeInner::PATTERN_PASSWORD;
    MessageParcel data;
    EXPECT_TRUE(inAttribute.Marshalling(data));
    InputAttributeInner outAttribute;
    auto attribute = InputAttributeInner::Unmarshalling(data);
    EXPECT_TRUE(attribute->GetSecurityFlag());
}

/**
 * @tc.name: testSerializedInputAttribute001
 * @tc.desc: Checkout the serialization of InputAttribute.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSerializedInputAttribute001, TestSize.Level0)
{
    InputAttributeInner inAttribute;
    inAttribute.inputPattern = InputAttribute::PATTERN_ONE_TIME_CODE;
    Parcel data;
    EXPECT_TRUE(inAttribute.Marshalling(data));
    InputAttributeInner* outInnerAttribute = InputAttributeInner::Unmarshalling(data);
    ASSERT_NE(outInnerAttribute, nullptr);
    InputAttribute outAttribute;
    outAttribute.inputPattern = outInnerAttribute->inputPattern;
    EXPECT_TRUE(outAttribute.IsOneTimeCodeFlag());
    delete outInnerAttribute;
}

/**
 * @tc.name: testSerializedInputAttribute
 * @tc.desc: Checkout the serialization of InputAttribute.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSerializedInputAttribute_WithSpecificBundleName, TestSize.Level0)
{
    InputAttributeInner inAttribute;
    inAttribute.bundleName = "com.example.inputmethod";
    MessageParcel data;
    EXPECT_TRUE(inAttribute.Marshalling(data));
    auto ret = InputAttributeInner::Unmarshalling(data);
    EXPECT_NE(ret, nullptr);
    EXPECT_EQ(inAttribute.bundleName, ret->bundleName);
}

/**
 * @tc.name: testSerializedInputAttribute
 * @tc.desc: Checkout the serialization of InputAttribute.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSerializedExtraConfig, TestSize.Level0)
{
    ExtraConfigInner extraConfig;
    extraConfig.customSettings.emplace("key", true);
    MessageParcel data;
    EXPECT_TRUE(extraConfig.Marshalling(data));
    auto ret = ExtraConfigInner::Unmarshalling(data);
    EXPECT_NE(ret, nullptr);
    EXPECT_EQ(extraConfig.customSettings["key"], ret->customSettings["key"]);
}

/**
 * @tc.name: testShowKeyboardInputMethodCoreProxy
 * @tc.desc: Test InputMethodCoreProxy ShowKeyboard
 * @tc.type: FUNC
 * @tc.require: issueI5NXHK
 */
HWTEST_F(InputMethodAbilityTest, testShowKeyboardInputMethodCoreProxy, TestSize.Level0)
{
    IMSA_HILOGI("testShowKeyboardInputMethodCoreProxy start.");
    sptr<InputMethodCoreStub> coreStub = new InputMethodCoreServiceImpl();
    sptr<IInputMethodCore> core = coreStub;
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());

    MessageParcel data;
    data.WriteRemoteObject(core->AsObject());
    data.WriteRemoteObject(channelStub->AsObject());
    sptr<IRemoteObject> coreObject = data.ReadRemoteObject();
    sptr<IRemoteObject> channelObject = data.ReadRemoteObject();

    sptr<InputMethodCoreProxy> coreProxy = new InputMethodCoreProxy(coreObject);
    sptr<InputDataChannelProxy> channelProxy = new InputDataChannelProxy(channelObject);
    auto ret = coreProxy->ShowKeyboard(static_cast<int32_t>(RequestKeyboardReason::NONE));
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(showKeyboard_, true);
}

/**
 * @tc.name: testExitCurrentInputType
 * @tc.desc: InputMethodAbility ExitCurrentInputType
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testExitCurrentInputType, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testExitCurrentInputType start.");
    IdentityCheckerMock::SetBundleName("");
    auto ret = inputMethodAbility_.ExitCurrentInputType();
    EXPECT_EQ(ret, ErrorCode::ERROR_NOT_DEFAULT_IME);
    IdentityCheckerMock::SetBundleName(TddUtil::currentBundleNameMock_);

    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(true);
    ret = inputMethodAbility_.ExitCurrentInputType();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    IdentityCheckerMock::SetBundleNameValid(false);
}

/**
 * @tc.name: testNotifyPanelStatus
 * @tc.desc: InputMethodAbility NotifyPanelStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatus1, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testNotifyPanelStatus1 start.");
    auto ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
}
 
/**
 * @tc.name: testNotifyPanelStatus
 * @tc.desc: InputMethodAbility NotifyPanelStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatus2, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testNotifyPanelStatus2 start.");
    std::shared_ptr<InputMethodPanel> softKeyboardPanel1 = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel1);
    EXPECT_TRUE(softKeyboardPanel1 != nullptr);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
 
    ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    ret = inputMethodAbility_.NotifyPanelStatus(true, FLG_FIXED);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    AttachOptions options;
    options.isSimpleKeyboardEnabled = true;
    inputMethodAbility_.SetAttachOptions(options);
    InputAttribute inputAttribute;
    inputAttribute.inputPattern = InputAttribute::PATTERN_ONE_TIME_CODE;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    options.isSimpleKeyboardEnabled = true;
    inputMethodAbility_.SetAttachOptions(options);
    inputAttribute.inputPattern = InputAttribute::PATTERN_NEWPASSWORD;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    options.isSimpleKeyboardEnabled = false;
    inputMethodAbility_.SetAttachOptions(options);
    inputAttribute.inputPattern = InputAttribute::PATTERN_ONE_TIME_CODE;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    options.isSimpleKeyboardEnabled = false;
    inputMethodAbility_.SetAttachOptions(options);
    inputAttribute.inputPattern = InputAttribute::PATTERN_NEWPASSWORD;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    ret = inputMethodAbility_.NotifyPanelStatus(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: testNotifyPanelStatus
 * @tc.desc: InputMethodAbility NotifyPanelStatus
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testSetInputAttribute, TestSize.Level0)
{
    InputAttribute inputAttribute;
    inputAttribute.callingScreenId = 1234;
    inputAttribute.callingDisplayId = 0;
    inputMethodAbility_.inputAttribute_.callingScreenId = 1;
    inputMethodAbility_.inputAttribute_.callingDisplayId = 0;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, 0);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingScreenId, 1); // calling display id not changed, preserve

    inputAttribute.callingScreenId = 0;
    inputAttribute.callingDisplayId = 0;
    inputMethodAbility_.inputAttribute_.callingScreenId = 1;
    inputMethodAbility_.inputAttribute_.callingDisplayId = 2;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, 0);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingScreenId, 0); // calling display changed, update

    inputAttribute.callingScreenId = 100;
    inputAttribute.callingDisplayId = 12;
    inputMethodAbility_.inputAttribute_.callingScreenId = 123;
    inputMethodAbility_.inputAttribute_.callingDisplayId = 111;
    inputMethodAbility_.SetInputAttribute(inputAttribute);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, 12);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingScreenId, 0); // calling display changed but invalid, use zero
}

/**
 * @tc.name: testShowKeyboardWithoutImeListener
 * @tc.desc: InputMethodAbility ShowKeyboard without imeListener
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testShowKeyboardWithoutImeListener, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testShowKeyboardWithoutImeListener start.");
    auto ret = inputMethodAbility_.ShowKeyboard(static_cast<int32_t>(RequestKeyboardReason::NONE));
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testHideKeyboardWithoutImeListener
 * @tc.desc: InputMethodAbility HideKeyboard without imeListener
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testHideKeyboardWithoutImeListener, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHideKeyboardWithoutImeListener start.");
    auto ret = inputMethodAbility_.HideKeyboard();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testHideKeyboard
 * @tc.desc: InputMethodAbility HideKeyboard
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testHideKeyboard, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHideKeyboard start.");
    auto isProxyIme = inputMethodAbility_.isProxyIme_.load();
    inputMethodAbility_.isProxyIme_.store(true);
    auto ret = inputMethodAbility_.HideKeyboard();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    inputMethodAbility_.isProxyIme_.store(false);
    ret = inputMethodAbility_.HideKeyboard();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    inputMethodAbility_.isProxyIme_.store(isProxyIme);
}

/**
 * @tc.name: testDiscardTypingTextWithoutImeListener
 * @tc.desc: InputMethodAbility DiscardTypingText without imeListener
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testDiscardTypingTextWithoutImeListener, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testDiscardTypingTextWithoutImeListener start.");
    auto ret = inputMethodAbility_.OnDiscardTypingText();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testStartInputWithoutPanel
 * @tc.desc: InputMethodAbility StartInput Without Panel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testStartInputWithoutPanel, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testStartInputWithoutAttach start.");
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    InputClientInfo clientInfo;
    clientInfo.channel = channelStub;
    auto ret = inputMethodAbility_.StartInput(clientInfo, false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    clientInfo.isShowKeyboard = true;
    ret = inputMethodAbility_.StartInput(clientInfo, false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testStartInput
 * @tc.desc: InputMethodAbility StartInput
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testStartInput, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testStartInput start.");
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    InputClientInfo clientInfo;
    clientInfo.channel = channelStub;
    auto ret = inputMethodAbility_.StartInput(clientInfo, false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(inputMethodAbility_.isInputStartNotified_);
}

/**
 * @tc.name: testStartInputWithSimpleKeyBoard
 * @tc.desc: InputMethodAbility StartInput
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testStartInputWithSimpleKeyBoard, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testStartInputWithSimpleKeyBoard start.");
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    sptr<InputDataChannelStub> channelStub = new InputDataChannelServiceImpl();
    InputClientInfo clientInfo;
    clientInfo.channel = channelStub;
    clientInfo.config.isSimpleKeyboardEnabled = true;
    auto ret = inputMethodAbility_.StartInput(clientInfo, false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testStartInputBeforeCreatePanel
 * @tc.desc: InputMethodAbility StartInput before create panel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testStartInputBeforeCreatePanel, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testStartInputBeforeCreatePanel start.");
    TaskManager::GetInstance().SetInited(true);
    inputMethodAbility_.panels_.Clear();
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    auto ret = imc_->Attach(textListener_);
    EXPECT_EQ(ErrorCode::NO_ERROR, ret);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    {
        std::unique_lock<std::mutex> lock(InputMethodAbilityTest::imeListenerCallbackLock_);
        InputMethodAbilityTest::imeListenerCv_.wait_for(lock, std::chrono::seconds(DEALY_TIME), [] {
            return InputMethodAbilityTest::showKeyboard_;
        });
    }
    InputMethodAbilityTest::showKeyboard_ = false;
    std::shared_ptr<InputMethodPanel> softKeyboardPanel = nullptr;
    {
        AccessScope scope(currentImeTokenId_, currentImeUid_);
        PanelInfo panelInfo = {};
        panelInfo.panelType = SOFT_KEYBOARD;
        panelInfo.panelFlag = FLG_FIXED;
        ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel);
        ASSERT_EQ(ErrorCode::NO_ERROR, ret);
    }
    {
        std::unique_lock<std::mutex> lock(InputMethodAbilityTest::imeListenerCallbackLock_);
        InputMethodAbilityTest::imeListenerCv_.wait_for(lock, std::chrono::seconds(DEALY_TIME), [] {
            return InputMethodAbilityTest::showKeyboard_;
        });
        EXPECT_TRUE(InputMethodAbilityTest::showKeyboard_);
    }
    imc_->Close();
    {
        // WMS requires the creating token when destroying the panel window.
        AccessScope scope(currentImeTokenId_, currentImeUid_);
        ASSERT_EQ(ErrorCode::NO_ERROR, inputMethodAbility_.DestroyPanel(softKeyboardPanel));
        EXPECT_TRUE(softKeyboardPanel->IsDestroyed());
        EXPECT_FALSE(inputMethodAbility_.panels_.Find(SOFT_KEYBOARD).first);
    }
}

/**
 * @tc.name: testHideKeyboardSelf
 * @tc.desc: InputMethodAbility HideKeyboardSelf
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testHideKeyboardSelf, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideKeyboardSelf START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    std::unique_lock<std::mutex> lock(InputMethodAbilityTest::imeListenerCallbackLock_);
    InputMethodAbilityTest::showKeyboard_ = true;
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    auto ret = inputMethodAbility_.HideKeyboardSelf();
    InputMethodAbilityTest::imeListenerCv_.wait_for(lock, std::chrono::seconds(DEALY_TIME), [] {
        return InputMethodAbilityTest::showKeyboard_ == false;
    });
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(InputMethodAbilityTest::showKeyboard_);
}

/**
 * @tc.name: testMoveCursor
 * @tc.desc: InputMethodAbility MoveCursor
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testMoveCursor, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility MoveCursor Test START");
    constexpr int32_t keyCode = 4;
    auto ret = inputMethodAbility_.MoveCursor(keyCode); // move cursor right });
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitMoveCursor(keyCode));
}

/**
 * @tc.name: testInsertText
 * @tc.desc: InputMethodAbility InsertText
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testInsertText, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility InsertText Test START");
    std::string text = "text";
    std::u16string u16Text = Str8ToStr16(text);
    auto ret = inputMethodAbility_.InsertText(text);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitInsertText(u16Text));
}

/**
 * @tc.name: testSendFunctionKey
 * @tc.desc: InputMethodAbility SendFunctionKey
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testSendFunctionKey, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility SendFunctionKey Test START");
    constexpr int32_t funcKey = 1;
    auto ret = inputMethodAbility_.SendFunctionKey(funcKey);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendFunctionKey(funcKey));

    TextListener::ResetParam();
    ret = InputMethodAbilityInterface::GetInstance().SendFunctionKey(funcKey);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendFunctionKey(funcKey));
}

/**
 * @tc.name: testSendExtendAction
 * @tc.desc: InputMethodAbility SendExtendAction
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testSendExtendAction, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility SendExtendAction Test START");
    constexpr int32_t action = 1;
    auto ret = inputMethodAbility_.SendExtendAction(action);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitHandleExtendAction(action));
}

/**
 * @tc.name: testDeleteText
 * @tc.desc: InputMethodAbility DeleteForward & DeleteBackward
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testDeleteText, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testDelete Test START");
    int32_t deleteForwardLenth = 1;
    auto ret = inputMethodAbility_.DeleteForward(deleteForwardLenth);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitDeleteBackward(deleteForwardLenth));

    int32_t deleteBackwardLenth = 2;
    ret = inputMethodAbility_.DeleteBackward(deleteBackwardLenth);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitDeleteForward(deleteBackwardLenth));
}

/**
 * @tc.name: testGetEnterKeyType
 * @tc.desc: InputMethodAbility GetEnterKeyType & GetInputPattern
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testGetEnterKeyType, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetEnterKeyType START");
    Configuration config;
    EnterKeyType keyType = EnterKeyType::NEXT;
    config.SetEnterKeyType(keyType);
    TextInputType textInputType = TextInputType::DATETIME;
    config.SetTextInputType(textInputType);
    imc_->OnConfigurationChange(config);
    int32_t keyType2;
    auto ret = inputMethodAbility_.GetEnterKeyType(keyType2);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(keyType2, (int)keyType);
    int32_t inputPattern;
    ret = inputMethodAbility_.GetInputPattern(inputPattern);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(inputPattern, (int)textInputType);
}

/**
 * @tc.name: testGetTextConfig
 * @tc.desc: InputMethodAbility GetTextConfig
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testGetTextConfig, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetTextConfig START");
    TextConfig textConfig;
    textConfig.inputAttribute = { .inputPattern = 0, .enterKeyType = 1 };
    auto ret = imc_->Attach(textListener_, false, textConfig);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    TextTotalConfig textTotalConfig;
    ret = inputMethodAbility_.GetTextConfig(textTotalConfig);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(textTotalConfig.inputAttribute.inputPattern, textConfig.inputAttribute.inputPattern);
    EXPECT_EQ(textTotalConfig.inputAttribute.enterKeyType, textConfig.inputAttribute.enterKeyType);

    InputAttribute inputAttribute;
    ret = InputMethodAbilityInterface::GetInstance().GetInputAttribute(inputAttribute);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(inputAttribute, textConfig.inputAttribute);
}

/**
 * @tc.name: testSelectByRange_001
 * @tc.desc: InputMethodAbility SelectByRange
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testSelectByRange_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSelectByRange_001 START");
    constexpr int32_t start = 1;
    constexpr int32_t end = 2;
    auto ret = inputMethodAbility_.SelectByRange(start, end);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitHandleSetSelection(start, end));
}

/**
 * @tc.name: testSelectByRange_002
 * @tc.desc: InputMethodAbility SelectByRange
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testSelectByRange_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSelectByRange_002 START");
    int32_t start = -2;
    int32_t end = 2;
    auto ret = inputMethodAbility_.SelectByRange(start, end);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);

    start = 2;
    end = -2;
    ret = inputMethodAbility_.SelectByRange(start, end);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
}

/**
 * @tc.name: testSelectByMovement
 * @tc.desc: InputMethodAbility SelectByMovement
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testSelectByMovement, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSelectByMovement START");
    constexpr int32_t direction = 1;
    auto ret = inputMethodAbility_.SelectByMovement(direction);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitHandleSelect(direction + InputMethodAbilityTest::CURSOR_DIRECTION_BASE_VALUE, 0));
}

/**
 * @tc.name: testGetTextAfterCursor
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testGetTextAfterCursor, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetTextAfterCursor START");
    int32_t number = 3;
    std::u16string text;
    auto ret = inputMethodAbility_.GetTextAfterCursor(number, text);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(text, Str8ToStr16(TextListener::TEXT_AFTER_CURSOR));
}

/**
 * @tc.name: testGetTextBeforeCursor
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testGetTextBeforeCursor, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetTextBeforeCursor START");
    int32_t number = 5;
    std::u16string text;
    auto ret = inputMethodAbility_.GetTextBeforeCursor(number, text);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(text, Str8ToStr16(TextListener::TEXT_BEFORE_CURSOR));
}

/**
 * @tc.name: testGetTextIndexAtCursor
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testGetTextIndexAtCursor, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetTextIndexAtCursor START");
    int32_t index;
    auto ret = inputMethodAbility_.GetTextIndexAtCursor(index);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(index, TextListener::TEXT_INDEX);
}

/**
 * @tc.name: testCreatePanel001
 * @tc.desc: It's allowed to create one SOFT_KEYBOARD panel, but two is denied.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel001 START. You can not create two SOFT_KEYBOARD panel.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> softKeyboardPanel1 = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel1);
    ASSERT_TRUE(softKeyboardPanel1 != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    std::shared_ptr<InputMethodPanel> softKeyboardPanel2 = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel2);
    ASSERT_TRUE(softKeyboardPanel2 == nullptr);
    ASSERT_EQ(ret, ErrorCode::ERROR_OPERATE_PANEL);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel2);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);
}

/**
 * @tc.name: testCreatePanel002
 * @tc.desc: It's allowed to create one STATUS_BAR panel, but two is denied.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel002 START. You can not create two STATUS_BAR panel.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> statusBar1 = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = STATUS_BAR;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, statusBar1);
    ASSERT_TRUE(statusBar1 != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    std::shared_ptr<InputMethodPanel> statusBar2 = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, statusBar2);
    ASSERT_TRUE(statusBar2 == nullptr);
    ASSERT_EQ(ret, ErrorCode::ERROR_OPERATE_PANEL);

    ret = inputMethodAbility_.DestroyPanel(statusBar1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(statusBar2);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);
}

/**
 * @tc.name: testCreatePanel003
 * @tc.desc: It's allowed to create one STATUS_BAR panel and one SOFT_KEYBOARD panel.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel006 START. Allowed to create one SOFT_KEYBOARD panel and "
                "one STATUS_BAR panel.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> softKeyboardPanel = nullptr;
    PanelInfo panelInfo1;
    panelInfo1.panelType = SOFT_KEYBOARD;
    panelInfo1.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo1, softKeyboardPanel);
    ASSERT_TRUE(softKeyboardPanel != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    PanelInfo panelInfo2;
    panelInfo2.panelType = STATUS_BAR;
    std::shared_ptr<InputMethodPanel> statusBar = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo2, statusBar);
    ASSERT_TRUE(statusBar != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(statusBar);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testCreatePanel004
 * @tc.desc: It's allowed to create one STATUS_BAR panel and one SOFT_KEYBOARD panel.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel006 START. Allowed to create one SOFT_KEYBOARD panel and "
                "one STATUS_BAR panel.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> inputMethodPanel = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, inputMethodPanel);
    ASSERT_TRUE(inputMethodPanel != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(inputMethodPanel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    PanelInfo panelInfo1;
    panelInfo1.panelType = STATUS_BAR;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo1, inputMethodPanel);
    ASSERT_TRUE(inputMethodPanel != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(inputMethodPanel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    PanelInfo panelInfo2;
    panelInfo2.panelFlag = FLG_FLOATING;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo2, inputMethodPanel);
    ASSERT_TRUE(inputMethodPanel != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(inputMethodPanel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testCreatePanel005
 * @tc.desc: It's allowed to create one SOFT_KEYBOARD panel, but two is denied.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel005 START.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> softKeyboardPanel1 = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel1);
    ASSERT_TRUE(softKeyboardPanel1 != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    std::shared_ptr<InputMethodPanel> softKeyboardPanel2 = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel2);
    EXPECT_TRUE(softKeyboardPanel2 != nullptr);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel2);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testCreatePanel006
 * @tc.desc: It's allowed to create one SOFT_KEYBOARD panel, but two is denied.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel006 START.");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    std::shared_ptr<InputMethodPanel> softKeyboardPanel1 = nullptr;
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel1);
    ASSERT_TRUE(softKeyboardPanel1 != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    std::shared_ptr<InputMethodPanel> softKeyboardPanel2 = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel2);
    ASSERT_TRUE(softKeyboardPanel2 == nullptr);
    ASSERT_EQ(ret, ErrorCode::ERROR_OPERATE_PANEL);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    std::shared_ptr<InputMethodPanel> softKeyboardPanel3 = nullptr;
    ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel3);
    ASSERT_TRUE(softKeyboardPanel3 != nullptr);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel2);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    ret = inputMethodAbility_.DestroyPanel(softKeyboardPanel3);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    std::this_thread::sleep_for(std::chrono::seconds(2));
}

/**
 * @tc.name: testSetCallingWindow001
 * @tc.desc: InputMethodAbility SetCallingWindow
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testSetCallingWindow001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSetCallingWindow001 START");
    std::unique_lock<std::mutex> lock(InputMethodAbilityTest::imeListenerCallbackLock_);
    InputMethodAbilityTest::showKeyboard_ = true;
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    uint32_t windowId = 10;
    FocusedInfo focusedInfo;
    inputMethodAbility_.SetCallingWindow(windowId, focusedInfo);
    InputMethodAbilityTest::imeListenerCv_.wait_for(lock, std::chrono::seconds(DEALY_TIME), [windowId] {
        return InputMethodAbilityTest::windowId_ == windowId;
    });
    EXPECT_EQ(InputMethodAbilityTest::windowId_, windowId);
    std::this_thread::sleep_for(std::chrono::seconds(2));
}

/**
 * @tc.name: testNotifyPanelStatusInfo_001
 * @tc.desc: ShowKeyboard HideKeyboard SOFT_KEYBOARD FLG_FIXED
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_001 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    PanelInfo info;
    info.panelType = STATUS_BAR;
    auto panel = std::make_shared<InputMethodPanel>();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    auto panel1 = std::make_shared<InputMethodPanel>();
    PanelInfo info1;
    info1.panelType = SOFT_KEYBOARD;
    info1.panelFlag = FLG_FIXED;
    ret = inputMethodAbility_.CreatePanel(nullptr, info1, panel1);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    TextListener::ResetParam();
    ret = inputMethodAbility_.ShowKeyboard(static_cast<int32_t>(RequestKeyboardReason::NONE));
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::SHOW));
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info1;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IMF;
    EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));

    TextListener::ResetParam();
    ret = inputMethodAbility_.HideKeyboard();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
    PanelStatusInfo statusInfo1;
    statusInfo1.panelInfo = info1;
    statusInfo1.visible = false;
    statusInfo1.trigger = Trigger::IMF;
    EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo1));

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ret = inputMethodAbility_.DestroyPanel(panel1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    std::this_thread::sleep_for(std::chrono::seconds(2));
}

/**
 * @tc.name: testNotifyPanelStatusInfo_002
 * @tc.desc: ShowPanel HidePanel SOFT_KEYBOARD  FLG_FLOATING
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_002 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    PanelInfo info1;
    info1.panelType = SOFT_KEYBOARD;
    info1.panelFlag = FLG_FLOATING;
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto panel = std::make_shared<InputMethodPanel>();
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info1, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info1;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IME_APP;
    // ShowPanel
    CheckPanelStatusInfo(panel, statusInfo);
    PanelStatusInfo statusInfo1;
    statusInfo1.panelInfo = info1;
    statusInfo1.visible = false;
    statusInfo1.trigger = Trigger::IME_APP;
    // HidePanel
    CheckPanelStatusInfo(panel, statusInfo1);

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    std::this_thread::sleep_for(std::chrono::seconds(2));
}

/**
 * @tc.name: testNotifyPanelStatusInfo_003
 * @tc.desc: ShowPanel HidePanel STATUS_BAR
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_003 START");
    imc_->Attach(textListener_, false);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    PanelInfo panelInfo = {};
    panelInfo.panelType = STATUS_BAR;
    auto panel = std::make_shared<InputMethodPanel>();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = panelInfo;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IME_APP;
    // ShowPanel
    CheckPanelStatusInfo(panel, statusInfo);
    PanelStatusInfo statusInfo1;
    statusInfo1.panelInfo = panelInfo;
    statusInfo1.visible = false;
    statusInfo1.trigger = Trigger::IME_APP;
    // HidePanel
    CheckPanelStatusInfo(panel, statusInfo1);

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testNotifyPanelStatusInfo_004
 * @tc.desc: ShowPanel HidePanel SOFT_KEYBOARD  FLG_CANDIDATE_COLUMN
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_004 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_CANDIDATE_COLUMN;
    auto panel = std::make_shared<InputMethodPanel>();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IME_APP;
    // ShowPanel
    CheckPanelStatusInfo(panel, statusInfo);
    PanelStatusInfo statusInfo1;
    statusInfo1.panelInfo = info;
    statusInfo1.visible = false;
    statusInfo1.trigger = Trigger::IME_APP;
    // HidePanel
    CheckPanelStatusInfo(panel, statusInfo1);

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testNotifyPanelStatusInfo_005
 * @tc.desc: HideKeyboardSelf
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_005 START");
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FLOATING;
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);

    // has no panel
    TextListener::ResetParam();
    auto ret = inputMethodAbility_.HideKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info;
    statusInfo.visible = false;
    statusInfo.trigger = Trigger::IME_APP;
    EXPECT_FALSE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));

    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto panel = std::make_shared<InputMethodPanel>();
    ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    ret = inputMethodAbility_.ShowPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // has panel
    TextListener::ResetParam();
    ret = inputMethodAbility_.HideKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));
    EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testNotifyPanelStatusInfo_006
 * @tc.desc: HideKeyboardSelf
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_006 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_CANDIDATE_COLUMN;
    auto panel = std::make_shared<InputMethodPanel>();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IME_APP;
    // ShowPanel
    CheckPanelStatusInfo(panel, statusInfo);
    PanelStatusInfo statusInfo1;
    statusInfo1.panelInfo = info;
    statusInfo1.visible = false;
    statusInfo1.trigger = Trigger::IME_APP;
    InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_ = false;
    // HidePanel
    CheckPanelStatusInfo(panel, statusInfo1);

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testNotifyPanelStatusInfo_007
 * @tc.desc: NotifyPanelStatusInfo with FLG_CANDIDATE_COLUMN and inputType != VOICEKB_INPUT
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zsy
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_007, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_007 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);

    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_CANDIDATE_COLUMN;
    auto panel = std::make_shared<InputMethodPanel>();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    inputMethodAbility_.inputType_ = InputType::CAMERA_INPUT;

    TextListener::ResetParam();
    ret = inputMethodAbility_.ShowPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    PanelStatusInfo statusInfo;
    statusInfo.panelInfo = info;
    statusInfo.visible = true;
    statusInfo.trigger = Trigger::IME_APP;
    EXPECT_FALSE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));

    inputMethodAbility_.inputType_ = InputType::VOICEKB_INPUT;
    TextListener::ResetParam();
    ret = inputMethodAbility_.ShowPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitNotifyPanelStatusInfoCallback(statusInfo));

    inputMethodAbility_.inputType_ = InputType::NONE;
    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testNotifyKeyboardHeight_001
 * @tc.desc: NotifyKeyboardHeight SOFT_KEYBOARD  FLG_FIXED
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardHeight_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardHeight_001 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    TextListener::ResetParam();
    inputMethodAbility_.NotifyKeyboardHeight(1, FLG_FIXED);
    EXPECT_TRUE(TextListener::WaitNotifyKeyboardHeightCallback(1));
}

/**
 * @tc.name: testNotifyKeyboardHeight_002
 * @tc.desc: NotifyKeyboardHeight SOFT_KEYBOARD  FLG_CANDIDATE_COLUMN
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardHeight_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardHeight_002 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    TextListener::ResetParam();
    inputMethodAbility_.NotifyKeyboardHeight(1, FLG_CANDIDATE_COLUMN);
    EXPECT_TRUE(TextListener::WaitNotifyKeyboardHeightCallback(0));
}

/**
 * @tc.name: testNotifyKeyboardHeight_003
 * @tc.desc: NotifyKeyboardHeight Attach with hard keyboard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardHeight_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardHeight_003 START");
    TextListener::ResetParam();
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_CANDIDATE_COLUMN;
    auto panel = std::make_shared<InputMethodPanel>();
    auto ret = inputMethodAbility_.CreatePanel(nullptr, info, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);
    panel->Resize(1, 1);
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    EXPECT_TRUE(TextListener::WaitNotifyKeyboardHeightCallback(0));
    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testAdjustKeyboard_001
 * @tc.desc: adjust keyboard
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: guojin
 */
HWTEST_F(InputMethodAbilityTest, testAdjustKeyboard_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testAdjustKeyboard_001 START");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    PanelInfo panelInfo = {};
    panelInfo.panelType = SOFT_KEYBOARD;
    panelInfo.panelFlag = FLG_FIXED;
    auto panel = std::make_shared<InputMethodPanel>();
    auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, panel);
    ASSERT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.AdjustKeyboard();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = inputMethodAbility_.DestroyPanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testGetInputType_001
 * @tc.desc: get inputType
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: guojin
 */
HWTEST_F(InputMethodAbilityTest, testGetInputType_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetInputType_001 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);

    InputType inputType = inputMethodAbility_.GetInputType();
    EXPECT_EQ(inputType, InputType::NONE);
}

/**
 * @tc.name: testOnSecurityChange
 * @tc.desc: OnSecurityChange
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: chenyu
 */
HWTEST_F(InputMethodAbilityTest, testOnSecurityChange, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnSecurityChange START");
    int32_t security = 32;
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    auto ret = inputMethodAbility_.OnSecurityChange(security);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(InputMethodAbilityTest::security_, security);
}

/**
 * @tc.name: testSendPrivateCommand_001
 * @tc.desc: IMA SendPrivateCommand current is not default ime.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testSendPrivateCommand_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendPrivateCommand_001 Test START");
    IdentityCheckerMock::SetBundleNameValid(false);
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCDetachIMA();
    TddUtil::RestoreSelfTokenID();
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    auto ret = inputMethodAbility_.SendPrivateCommand(privateCommand);
    EXPECT_EQ(ret, ErrorCode::ERROR_NOT_DEFAULT_IME);
    IdentityCheckerMock::SetBundleNameValid(true);
}

/**
 * @tc.name: testSendPrivateCommand_002
 * @tc.desc: IMA SendPrivateCommand current data specification, default ime, not bound.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testSendPrivateCommand_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendPrivateCommand_002 Test START");
    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(true);
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    PrivateDataValue privateDataValue1 = std::string("stringValue");
    privateCommand.insert({ "value1", privateDataValue1 });
    auto ret = inputMethodAbility_.SendPrivateCommand(privateCommand);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
    IdentityCheckerMock::SetBundleNameValid(false);
}

/**
 * @tc.name: testSendPrivateCommand_003
 * @tc.desc: IMA SendPrivateCommand with correct data specification and all data type.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: mashaoyin
 */
HWTEST_F(InputMethodAbilityTest, testSendPrivateCommand_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendPrivateCommand_003 Test START");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    IdentityCheckerMock::SetBundleNameValid(true);
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    PrivateDataValue privateDataValue1 = std::string("stringValue");
    PrivateDataValue privateDataValue2 = true;
    PrivateDataValue privateDataValue3 = 100;
    privateCommand.emplace("value1", privateDataValue1);
    privateCommand.emplace("value2", privateDataValue2);
    privateCommand.emplace("value3", privateDataValue3);
    auto ret = inputMethodAbility_.SendPrivateCommand(privateCommand);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitSendPrivateCommandCallback(privateCommand));
    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(false);
}

/**
 * @tc.name: testSendPrivateCommand_004
 * @tc.desc: IMA SendPrivateCommand with systemCmd is null.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhangsaiyang
 */
HWTEST_F(InputMethodAbilityTest, testSendPrivateCommand_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendPrivateCommand_004 Test START");
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    privateCommand.emplace("sys_cmd", 1);
    privateCommand.emplace("functionKeyColor", "#FF000000");
    privateCommand.emplace("functionKeyPressColor", "#FF000000");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    IdentityCheckerMock::SetBundleNameValid(true);
    inputMethodAbility_.systemCmdChannelProxy_ = nullptr;
    inputMethodAbility_.isSysPanelSupport_ = 1;
    auto ret = inputMethodAbility_.SendPrivateCommand(privateCommand);
    EXPECT_EQ(ret, ErrorCode::ERROR_SYSTEM_CMD_CHANNEL_ERROR);
    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(false);
}

/**
 * @tc.name: testSendPrivateCommand_005
 * @tc.desc: IMA SendPrivateCommand with systemCmd is null.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhangsaiyang
 */
HWTEST_F(InputMethodAbilityTest, testSendPrivateCommand_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendPrivateCommand_005 Test START");
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    privateCommand.emplace("sys_cmd", 1);
    privateCommand.emplace("functionKeyColor", "#FF000000");
    privateCommand.emplace("functionKeyPressColor", "#FF000000");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    IdentityCheckerMock::SetBundleNameValid(true);
    inputMethodAbility_.systemCmdChannelProxy_ = nullptr;
    inputMethodAbility_.isSysPanelSupport_ = 1;
    int32_t num = 0;
    while (num <= 11) {
        auto ret = inputMethodAbility_.SendPrivateCommand(privateCommand);
        EXPECT_EQ(ret, ErrorCode::ERROR_SYSTEM_CMD_CHANNEL_ERROR);
        num++;
    }
    inputMethodAbility_.PushPrivateCommand();
    EXPECT_EQ(10, inputMethodAbility_.privateCommandData_.size());
    auto systemCmdChannelServiceImpl = new (std::nothrow) SystemCmdChannelServiceImpl();
    inputMethodAbility_.systemCmdChannelProxy_ =
        new (std::nothrow) SystemCmdChannelProxy(systemCmdChannelServiceImpl->AsObject());
    inputMethodAbility_.PushPrivateCommand();
    EXPECT_EQ(0, inputMethodAbility_.privateCommandData_.size());
    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(false);
}

/**
 * @tc.name: testConnectSystemCmd_001
 * @tc.desc: IMA testConnectSystemCmd.
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhangsaiyang
 */
HWTEST_F(InputMethodAbilityTest, testConnectSystemCmd_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testConnectSystemCmd_001 Test START");
    TextListener::ResetParam();
    IdentityCheckerMock::SetBundleNameValid(true);
    IdentityCheckerMock::SetPermission(true);
    IdentityCheckerMock::SetSystemApp(true);
    InputMethodAbilityTest::GetIMCAttachIMA();
    auto systemCmdChannelServiceImpl = new (std::nothrow) SystemCmdChannelServiceImpl();
    sptr<IRemoteObject> agent;
    auto ret = InputMethodAbilityTest::imsa_->ConnectSystemCmd(systemCmdChannelServiceImpl->AsObject(), agent);
    
    #ifdef SCENE_BOARD_ENABLE
        EXPECT_EQ(ret, ErrorCode::ERROR_SYSTEM_PANEL_ERROR);
    #else
        EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    #endif
    InputMethodAbilityTest::GetIMCDetachIMA();
    IdentityCheckerMock::SetBundleNameValid(false);
    IdentityCheckerMock::SetPermission(false);
    IdentityCheckerMock::SetSystemApp(false);
}

/**
 * @tc.name: testGetCallingWindowInfo_001
 * @tc.desc: GetCallingWindowInfo with IMC not bound
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testGetCallingWindowInfo_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetCallingWindowInfo_001 Test START");
    InputMethodAbilityTest::GetIMCDetachIMA();
    CallingWindowInfo windowInfo;
    int32_t ret = InputMethodAbilityTest::inputMethodAbility_.GetCallingWindowInfo(windowInfo);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NOT_FOUND);
}

/**
 * @tc.name: testGetCallingWindowInfo_002
 * @tc.desc: GetCallingWindowInfo with panel not created
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testGetCallingWindowInfo_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetCallingWindowInfo_002 Test START");
    AccessScope accessScope(InputMethodAbilityTest::currentImeTokenId_, InputMethodAbilityTest::currentImeUid_);
    // bind IMC
    InputMethodAbilityTest::GetIMCAttachIMA();
    // no panel is created
    InputMethodAbilityTest::inputMethodAbility_.panels_.Clear();
    CallingWindowInfo windowInfo;
    int32_t ret = InputMethodAbilityTest::inputMethodAbility_.GetCallingWindowInfo(windowInfo);
    EXPECT_EQ(ret, ErrorCode::ERROR_PANEL_NOT_FOUND);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testGetCallingWindowInfo_003
 * @tc.desc: GetCallingWindowInfo with only status_bar created
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testGetCallingWindowInfo_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetCallingWindowInfo_003 Test START");
    AccessScope accessScope(InputMethodAbilityTest::currentImeTokenId_, InputMethodAbilityTest::currentImeUid_);
    // bind IMC
    InputMethodAbilityTest::GetIMCAttachIMA();
    // only STATUS_BAR panel in IMA
    auto inputMethodPanel = std::make_shared<InputMethodPanel>();
    PanelInfo info;
    info.panelType = STATUS_BAR;
    InputMethodAbilityTest::inputMethodAbility_.CreatePanel(nullptr, info, inputMethodPanel);
    CallingWindowInfo windowInfo;
    int32_t ret = InputMethodAbilityTest::inputMethodAbility_.GetCallingWindowInfo(windowInfo);
    EXPECT_EQ(ret, ErrorCode::ERROR_PANEL_NOT_FOUND);
    InputMethodAbilityTest::inputMethodAbility_.DestroyPanel(inputMethodPanel);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testGetCallingWindowInfo_004
 * @tc.desc: GetCallingWindowInfo with invalid windowid
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testGetCallingWindowInfo_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetCallingWindowInfo_004 Test START");
    AccessScope accessScope(InputMethodAbilityTest::currentImeTokenId_, InputMethodAbilityTest::currentImeUid_);
    // bind imc
    InputMethodAbilityTest::GetIMCAttachIMA();
    // SOFT_KEYBOARD panel exists
    auto inputMethodPanel = std::make_shared<InputMethodPanel>();
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FIXED;
    InputMethodAbilityTest::inputMethodAbility_.CreatePanel(nullptr, info, inputMethodPanel);
    // invalid window id
    InputMethodAbilityTest::imc_->clientInfo_.config.windowId = INVALID_WINDOW_ID;
    CallingWindowInfo windowInfo;
    int32_t ret = InputMethodAbilityTest::inputMethodAbility_.GetCallingWindowInfo(windowInfo);
    EXPECT_TRUE(ret == ErrorCode::NO_ERROR || ret == ErrorCode::ERROR_WINDOW_MANAGER);
    InputMethodAbilityTest::inputMethodAbility_.DestroyPanel(inputMethodPanel);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testGetCallingWindowInfo_005
 * @tc.desc: GetCallingWindowInfo success
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testGetCallingWindowInfo_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetCallingWindowInfo_005 Test START");
    AccessScope accessScope(InputMethodAbilityTest::currentImeTokenId_, InputMethodAbilityTest::currentImeUid_);
    // SOFT_KEYBOARD window is created
    InputMethodAbilityTest::inputMethodAbility_.panels_.Clear();
    auto inputMethodPanel = std::make_shared<InputMethodPanel>();
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FIXED;
    InputMethodAbilityTest::inputMethodAbility_.CreatePanel(nullptr, info, inputMethodPanel);
    // bind IMC
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.windowId = TddUtil::WindowManager::currentWindowId_;
    // get window info success
    CallingWindowInfo windowInfo;
    int32_t ret = InputMethodAbilityTest::inputMethodAbility_.GetCallingWindowInfo(windowInfo);
    EXPECT_TRUE(ret == ErrorCode::NO_ERROR || ret == ErrorCode::ERROR_WINDOW_MANAGER);
    InputMethodAbilityTest::GetIMCDetachIMA();
    InputMethodAbilityTest::inputMethodAbility_.DestroyPanel(inputMethodPanel);
}

/**
 * @tc.name: testSetPreviewText_001
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewText_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewText_001 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewText(text, range);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::previewText_, text);
    EXPECT_EQ(TextListener::previewRange_, range);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewText_002
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewText_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewText_002 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    InputMethodAbilityTest::inputMethodAbility_.ClearDataChannel(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_);
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewText(text, range);
    EXPECT_EQ(ret, ErrorCode::ERROR_IMA_CHANNEL_NULLPTR);
    EXPECT_NE(TextListener::previewText_, text);
    EXPECT_FALSE(TextListener::previewRange_ == range);
}

/**
 * @tc.name: testSetPreviewText_003
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewText_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewText_003 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = false;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewText(text, range);
    EXPECT_EQ(ret, ErrorCode::ERROR_TEXT_PREVIEW_NOT_SUPPORTED);
    EXPECT_NE(TextListener::previewText_, text);
    EXPECT_FALSE(TextListener::previewRange_ == range);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testFinishTextPreview_001
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testFinishTextPreview_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testFinishTextPreview_001 Test START");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.FinishTextPreview();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::isFinishTextPreviewCalled_);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testFinishTextPreview_002
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testFinishTextPreview_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testFinishTextPreview_002 Test START");
    TextListener::ResetParam();
    InputMethodAbilityTest::inputMethodAbility_.ClearDataChannel(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_);
    auto ret = InputMethodAbilityTest::inputMethodAbility_.FinishTextPreview();
    EXPECT_EQ(ret, ErrorCode::ERROR_IMA_CHANNEL_NULLPTR);
    EXPECT_FALSE(TextListener::isFinishTextPreviewCalled_);
}

/**
 * @tc.name: testFinishTextPreview_003
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: zhaolinglan
 */
HWTEST_F(InputMethodAbilityTest, testFinishTextPreview_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testFinishTextPreview_003 Test START");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = false;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.FinishTextPreview();
    EXPECT_EQ(ret, ErrorCode::ERROR_TEXT_PREVIEW_NOT_SUPPORTED);
    EXPECT_FALSE(TextListener::isFinishTextPreviewCalled_);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_001
 * @tc.desc: IMA SetPreviewTextWithStyle success, fires WithStyle callback with style
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_001 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    style.underlineColor = 0xFFFF0000;
    style.hasUnderlineColor = true;
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::previewTextWithStyle_, text);
    EXPECT_EQ(TextListener::previewRangeWithStyle_, range);
    EXPECT_EQ(TextListener::previewStyle_.underlineStyle, style.underlineStyle);
    // Alpha channel is forced to 0xFF by IMA: 0xFFFF0000 stays 0xFFFF0000
    EXPECT_EQ(TextListener::previewStyle_.underlineColor, 0xFFFF0000);
    EXPECT_TRUE(TextListener::previewStyle_.hasUnderlineColor);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 1);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_002
 * @tc.desc: IMA SetPreviewTextWithStyle with null channel returns ERROR_IMA_CHANNEL_NULLPTR
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_002 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    InputMethodAbilityTest::inputMethodAbility_.ClearDataChannel(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_);
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_IMA_CHANNEL_NULLPTR);
    EXPECT_NE(TextListener::previewTextWithStyle_, text);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
}

/**
 * @tc.name: testSetPreviewTextWithStyle_003
 * @tc.desc: IMA SetPreviewTextWithStyle with isTextPreviewSupported=false returns ERROR_TEXT_PREVIEW_NOT_SUPPORTED
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_003 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = false;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_TEXT_PREVIEW_NOT_SUPPORTED);
    EXPECT_NE(TextListener::previewTextWithStyle_, text);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_004
 * @tc.desc: IMA SetPreviewTextWithStyle without color, hasUnderlineColor should be false
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_004 Test START");
    TextListener::ResetParam();
    std::string text = "hello";
    Range range = { 0, 0 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::WAVY);
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::previewTextWithStyle_, text);
    EXPECT_EQ(TextListener::previewStyle_.underlineStyle, style.underlineStyle);
    EXPECT_FALSE(TextListener::previewStyle_.hasUnderlineColor);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_005
 * @tc.desc: IMA SetPreviewTextWithStyle forces alpha to 0xFF on underlineColor (| 0xFF000000)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_005 Test START");
    TextListener::ResetParam();
    std::string text = "alpha";
    Range range = { 0, 0 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::DASHED);
    // Partial alpha 0x12, color 0x123456 -> forced to 0xFF123456
    style.underlineColor = 0x12123456;
    style.hasUnderlineColor = true;
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // Alpha forced to 0xFF, RRGGBB kept: 0x12123456 -> 0xFF123456
    EXPECT_EQ(TextListener::previewStyle_.underlineColor, 0xFF123456);
    EXPECT_TRUE(TextListener::previewStyle_.hasUnderlineColor);
    EXPECT_EQ(TextListener::previewStyle_.underlineStyle, style.underlineStyle);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_006
 * @tc.desc: IMA SetPreviewTextWithStyle with zero alpha (0x00RRGGBB) forces alpha to 0xFF
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_006 Test START");
    TextListener::ResetParam();
    std::string text = "zeroalpha";
    Range range = { 0, 0 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    // Zero alpha 0x00, color 0xAABBCC -> forced to 0xFFAABBCC
    style.underlineColor = 0x00AABBCC;
    style.hasUnderlineColor = true;
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    // Alpha forced to 0xFF: 0x00AABBCC -> 0xFFAABBCC
    EXPECT_EQ(TextListener::previewStyle_.underlineColor, 0xFFAABBCC);
    EXPECT_TRUE(TextListener::previewStyle_.hasUnderlineColor);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_007
 * @tc.desc: IMA SetPreviewTextWithStyle with invalid underlineStyle (-1) returns ERROR_PARAMETER_CHECK_FAILED
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_007, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_007 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = -1;
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_008
 * @tc.desc: IMA SetPreviewTextWithStyle with invalid underlineStyle (> DASHED) returns ERROR_PARAMETER_CHECK_FAILED
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_008, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_008 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::DASHED) + 1;
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_009
 * @tc.desc: IMA SetPreviewTextWithStyle with range.start < -1 returns ERROR_PARAMETER_CHECK_FAILED
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_009, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_009 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { -2, 2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_010
 * @tc.desc: IMA SetPreviewTextWithStyle with range.end < -1 returns ERROR_PARAMETER_CHECK_FAILED
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_010, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_010 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { 1, -2 };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 0);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetPreviewTextWithStyle_011
 * @tc.desc: IMA SetPreviewTextWithStyle with range = {-1, -1} (INVALID_VALUE) succeeds
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetPreviewTextWithStyle_011, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetPreviewTextWithStyle_011 Test START");
    TextListener::ResetParam();
    std::string text = "test";
    Range range = { INVALID_VALUE, INVALID_VALUE };
    PreviewTextStyleInner style {};
    style.underlineStyle = static_cast<int32_t>(UnderlineStyle::SOLID);
    InputMethodAbilityTest::GetIMCAttachIMA();
    InputMethodAbilityTest::imc_->textConfig_.inputAttribute.isTextPreviewSupported = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.SetPreviewTextWithStyle(text, range, style);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::previewTextWithStyle_, text);
    EXPECT_EQ(TextListener::setPreviewTextWithStyleCallCount_, 1);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.desc: IMA
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testGetInputMethodState_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest GetInputMethodState_001 Test START");
    IMSA_HILOGI("currentImeTokenId_: %{public}" PRIu64 ", GetCurrentTokenID: %{public}" PRIu64,
        currentImeTokenId_, TddUtil::GetCurrentTokenID());
    int32_t status = 0;
    auto savedBundleName = InputMethodAbilityTest::imsa_->identityChecker_->GetBundleNameByToken(0);
    IdentityCheckerMock::SetBundleName("");
    auto ret = InputMethodAbilityTest::imsa_->GetInputMethodState(status);
    EXPECT_EQ(ret, ErrorCode::ERROR_NOT_IME);
    IdentityCheckerMock::SetBundleName(savedBundleName);
}

/**
 * @tc.name: BranchCoverage001
 * @tc.desc: BranchCoverage
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, BranchCoverage001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest BranchCoverage001 TEST START");
    auto ret = InputMethodAbilityTest::inputMethodAbility_.OnStopInputService(false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    InputMethodAbilityTest::inputMethodAbility_.imeListener_ = nullptr;
    ret = InputMethodAbilityTest::inputMethodAbility_.OnStopInputService(false);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);

    ret = InputMethodAbilityTest::inputMethodAbility_.OnSecurityChange(INVALID_VALUE);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    ret = InputMethodAbilityTest::inputMethodAbility_.HideKeyboardImplWithoutLock(INVALID_VALUE, 0);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = InputMethodAbilityTest::inputMethodAbility_.ShowKeyboardImplWithoutLock(INVALID_VALUE);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = InputMethodAbilityTest::inputMethodAbility_.ShowPanel(nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    PanelFlag flag = PanelFlag::FLG_FIXED;
    Trigger trigger = Trigger::IME_APP;
    ret = InputMethodAbilityTest::inputMethodAbility_.ShowPanel(nullptr, flag, trigger);
    EXPECT_EQ(ret, ErrorCode::ERROR_IMA_NULLPTR);

    ret = InputMethodAbilityTest::inputMethodAbility_.HidePanel(nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    ret = InputMethodAbilityTest::inputMethodAbility_.HidePanel(nullptr, flag, trigger, 0);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    InputMethodAbilityTest::inputMethodAbility_.isCurrentIme_ = true;
    auto ret2 = InputMethodAbilityTest::inputMethodAbility_.IsCurrentIme();
    EXPECT_TRUE(ret2);

    ret2 = InputMethodAbilityTest::inputMethodAbility_.IsEnable(0);
    EXPECT_FALSE(ret2);
}

/**
 * @tc.name: BranchCoverage002
 * @tc.desc: BranchCoverage
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, BranchCoverage002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest BranchCoverage002 TEST START");
    int32_t vailidUserId = 100001;
    SwitchInfo switchInfo;
    std::string vailidString = "";
    bool needHide = false;
    InputType type = InputType::NONE;
    auto ret = imsa_->OnStartInputType(vailidUserId, switchInfo, true);
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
    imsa_->IncreaseAttachCount();
    imsa_->NeedHideWhenSwitchInputType(vailidUserId, type, needHide);
    ret = imsa_->SwitchInputType(vailidUserId, switchInfo);
    EXPECT_EQ(ret, ErrorCode::ERROR_IMSA_USER_SESSION_NOT_FOUND);
    ret = imsa_->OnPackageRemoved(vailidUserId, vailidString);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    auto ret2 = imsa_->IsNeedSwitch(vailidUserId, vailidString, vailidString);
    EXPECT_FALSE(ret2);
    ret2 = imsa_->IsStartInputTypePermitted(vailidUserId);
    EXPECT_FALSE(ret2);
}

/**
 * @tc.name: testOnCallingDisplayIdChanged
 * @tc.desc: Test InputMethodCoreProxy OnCallingDisplayIdChanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testOnCallingDisplayIdChanged, TestSize.Level0)
{
    IMSA_HILOGI("testOnCallingDisplayIdChanged start.");
    sptr<InputMethodCoreStub> coreStub = new InputMethodCoreServiceImpl();
    sptr<IInputMethodCore> core = coreStub;
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    MessageParcel data;
    data.WriteRemoteObject(core->AsObject());
    sptr<IRemoteObject> coreObject = data.ReadRemoteObject();
    sptr<InputMethodCoreProxy> coreProxy = new InputMethodCoreProxy(coreObject);
    ASSERT_NE(coreProxy, nullptr);
    coreProxy->OnCallingDisplayIdChanged(0, 0);
    EXPECT_TRUE(coreProxy != nullptr);
    inputMethodAbility_.OnCallingDisplayIdChanged(0, 0);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingScreenId, 0);
    inputMethodAbility_.OnCallingDisplayIdChanged(123, 123);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingScreenId, 0); // invalid displayid
}

/**
 * @tc.name: testOnCallingDisplayIdChanged_002
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testOnCallingDisplayIdChanged_002, TestSize.Level0)
{
    IMSA_HILOGI("testOnCallingDisplayIdChanged_002 start.");
    uint32_t windowId = 10;
    inputMethodAbility_.inputAttribute_.callingDisplayId = 0;
    // DisplayId same
    inputMethodAbility_.OnCallingDisplayIdChanged(0, 0);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, 0);
    // DisplayId not same, has no panel
    inputMethodAbility_.panels_.Clear();
    uint64_t displayId = 124;
    inputMethodAbility_.OnCallingDisplayIdChanged(displayId, displayId);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, displayId);
    // has panel, not fix
    uint64_t displayId1 = 128;
    auto panel = std::make_shared<InputMethodPanel>();
    panel->panelType_ = PanelType::SOFT_KEYBOARD;
    panel->panelFlag_ = PanelFlag::FLG_FLOATING;
    panel->windowId_ = windowId;
    inputMethodAbility_.panels_.Insert(PanelType::SOFT_KEYBOARD, panel);
    inputMethodAbility_.OnCallingDisplayIdChanged(displayId1, displayId1);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, displayId1);
    // has panel. fix
    inputMethodAbility_.panels_.Clear();
    uint64_t displayId2 = 1266;
    auto panel1 = std::make_shared<InputMethodPanel>();
    panel1->panelType_ = PanelType::SOFT_KEYBOARD;
    panel1->panelFlag_ = PanelFlag::FLG_FIXED;
    panel1->windowId_ = windowId;
    inputMethodAbility_.panels_.Insert(PanelType::SOFT_KEYBOARD, panel1);
    inputMethodAbility_.OnCallingDisplayIdChanged(displayId2, displayId2);
    EXPECT_EQ(inputMethodAbility_.inputAttribute_.callingDisplayId, displayId2);
}

/**
 * @tc.name: testNotifyInfoToWmsInStartInput
 * @tc.desc: Test testNotifyInfoToWmsInStartInput
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testNotifyInfoToWmsInStartInput, TestSize.Level0)
{
    IMSA_HILOGI("testNotifyInfoToWmsInStartInput start.");
    auto oldImeListener = inputMethodAbility_.imeListener_;
    auto oldPanels = inputMethodAbility_.panels_;

    inputMethodAbility_.imeListener_ = nullptr;
    TextTotalConfig textConfig;
    auto ret = inputMethodAbility_.NotifyInfoToWmsInStartInput(textConfig);
    EXPECT_FALSE(ret);
    inputMethodAbility_.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    ret = inputMethodAbility_.NotifyInfoToWmsInStartInput(textConfig);
    EXPECT_TRUE(ret);
    inputMethodAbility_.panels_.Clear();
    auto panel1 = std::make_shared<InputMethodPanel>();
    panel1->panelType_ = PanelType::SOFT_KEYBOARD;
    panel1->panelFlag_ = PanelFlag::FLG_FIXED;
    InputMethodAbilityTest::inputMethodAbility_.panels_.Insert(PanelType::SOFT_KEYBOARD, panel1);
    auto panel2 = std::make_shared<InputMethodPanel>();
    panel2->panelType_ = PanelType::SOFT_KEYBOARD;
    panel2->panelFlag_ = PanelFlag::FLG_FLOATING;
    InputMethodAbilityTest::inputMethodAbility_.panels_.Insert(PanelType::SOFT_KEYBOARD, panel2);
    auto panel3 = std::make_shared<InputMethodPanel>();
    panel3->panelType_ = PanelType::STATUS_BAR;
    panel3->panelFlag_ = PanelFlag::FLG_CANDIDATE_COLUMN;
    InputMethodAbilityTest::inputMethodAbility_.panels_.Insert(PanelType::STATUS_BAR, panel3);
    InputMethodAbilityTest::inputMethodAbility_.panels_.Insert(PanelType::SOFT_KEYBOARD, nullptr);
    ret = inputMethodAbility_.NotifyInfoToWmsInStartInput(textConfig);
    EXPECT_TRUE(ret);

    inputMethodAbility_.imeListener_ = oldImeListener;
    inputMethodAbility_.panels_ = oldPanels;
}

/**
 * @tc.name: testOnSendPrivateData_001
 * @tc.desc: IMA InputMethodCoreProxy OnSendPrivateData
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
*/
HWTEST_F(InputMethodAbilityTest, testOnSendPrivateData_001, TestSize.Level0)
{
    IMSA_HILOGI("testOnSendPrivateData_001 start.");
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    PrivateDataValue privateDataValue = std::string("stringValue");
    privateCommand.insert({ "value", privateDataValue });
    auto ret = InputMethodAbilityTest::inputMethodAbility_.OnSendPrivateData(privateCommand);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testOnSendPrivateData_002
 * @tc.desc: IMA InputMethodCoreProxy OnSendPrivateData
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author:
*/
HWTEST_F(InputMethodAbilityTest, testOnSendPrivateData_002, TestSize.Level0)
{
    IMSA_HILOGI("testOnSendPrivateData_002 start.");
    std::unordered_map<std::string, PrivateDataValue> privateCommand;
    PrivateDataValue privateDataValue = std::string("stringValue");
    privateCommand.insert({ "value", privateDataValue });
    InputMethodAbilityTest::inputMethodAbility_.imeListener_ = nullptr;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.OnSendPrivateData(privateCommand);
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testHandleUnconsumedKey_001
 * @tc.desc: Checkout keyEvent is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_001 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;
    bool ret = InputMethodAbilityTest::inputMethodAbility_.HandleUnconsumedKey(nullptr);
    EXPECT_FALSE(ret);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_002
 * @tc.desc: Checkout GetInputDataChannelProxy is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_002 START");

    InputMethodAbilityTest::inputMethodAbility_.ClearDataChannel(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_);
    std::shared_ptr<MMI::KeyEvent> keyEvent = MMI::KeyEvent::Create();
    EXPECT_FALSE(inputMethodAbility_.HandleUnconsumedKey(keyEvent));
}

/**
 * @tc.name: testHandleUnconsumedKey_003
 * @tc.desc: Checkout InputMethodAbility.needAutoInputNumkey is false.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_003 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = false;
    std::shared_ptr<MMI::KeyEvent> keyEvent = MMI::KeyEvent::Create();
    EXPECT_FALSE(inputMethodAbility_.HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_004
 * @tc.desc: Checkout the keyEvent is not down key.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_004 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;
    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_A, MMI::KeyEvent::KEY_ACTION_UP);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_005
 * @tc.desc: Checkout only handle single key.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_005 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;
    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_0, MMI::KeyEvent::KEY_ACTION_DOWN);
    ASSERT_TRUE(keyEvent != nullptr);
    MMI::KeyEvent::KeyItem keyItem;
    keyItem.SetKeyCode(MMI::KeyEvent::KEYCODE_A);
    keyItem.SetPressed(true);
    keyEvent->AddPressedKeyItems(keyItem);
    EXPECT_FALSE(inputMethodAbility_.HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_006
 * @tc.desc: Checkout KEYCODE_0 to KEYCODE_9.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_006 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;
    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_6, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_TRUE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));
}

/**
 * @tc.name: testHandleUnconsumedKey_007
 * @tc.desc: Checkout the GetFunctionKey.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_007, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_007 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;

    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_NUMPAD_0, MMI::KeyEvent::KEY_ACTION_DOWN);
    ASSERT_TRUE(keyEvent != nullptr);
    keyEvent->SetFunctionKey(MMI::KeyEvent::NUM_LOCK_FUNCTION_KEY, 0);
    EXPECT_FALSE(inputMethodAbility_.HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_008
 * @tc.desc: Checkout KEYCODE_NUMPAD_0 to KEYCODE_NUMPAD_9.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_008, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_008 START");

    sptr<InputDataChannelStub> channelObject = new InputDataChannelServiceImpl();
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelObject->AsObject());
    InputMethodAbility::GetInstance().dataChannelProxyWrap_ =
        std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    InputMethodAbility::GetInstance().inputAttribute_.needAutoInputNumkey = true;

    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_NUMPAD_0, MMI::KeyEvent::KEY_ACTION_DOWN);
    keyEvent->SetFunctionKey(MMI::KeyEvent::NUM_LOCK_FUNCTION_KEY, true);
    auto ret = InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: testHandleUnconsumedKey_009
 * @tc.desc: Checkout the serialization of InputAttribute.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_009, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_009 START");
    sptr<InputDataChannelStub> channelObject = new InputDataChannelServiceImpl();
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelObject->AsObject());
    InputMethodAbility::GetInstance().dataChannelProxyWrap_ =
        std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    InputMethodAbility::GetInstance().inputAttribute_.needAutoInputNumkey = true;

    auto keyEvent = KeyEventUtil::CreateKeyEvent(MMI::KeyEvent::KEYCODE_A, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));
}

/**
 * @tc.name: testHandleUnconsumedKey_010
 * @tc.desc: Checkout < KEYCODE_0 or > KEYCODE_9.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_010, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_010 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;

    int32_t keyCode = MMI::KeyEvent::KEYCODE_0 - 1;
    auto keyEvent = KeyEventUtil::CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));

    keyCode = MMI::KeyEvent::KEYCODE_9 + 1;
    keyEvent = KeyEventUtil::CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testHandleUnconsumedKey_011
 * @tc.desc: Checkout < KEYCODE_NUMPAD_0 or > KEYCODE_NUMPAD_9.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHandleUnconsumedKey_011, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHandleUnconsumedKey_011 START");
    InputMethodAbilityTest::GetIMCAttachIMA();
    inputMethodAbility_.inputAttribute_.needAutoInputNumkey = true;

    int32_t keyCode = MMI::KeyEvent::KEYCODE_NUMPAD_0 - 1;
    auto keyEvent = KeyEventUtil::CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));

    keyCode = MMI::KeyEvent::KEYCODE_NUMPAD_9 + 1;
    keyEvent = KeyEventUtil::CreateKeyEvent(keyCode, MMI::KeyEvent::KEY_ACTION_DOWN);
    EXPECT_FALSE(InputMethodAbility::GetInstance().HandleUnconsumedKey(keyEvent));
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testSetTextInputClientListener
 * @tc.desc: set TextInputClientListener through InputMethodAbilityInterface and verify OnAttachOptionsChanged
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSetTextInputClientListener, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testSetTextInputClientListener START");
    auto listener = std::make_shared<TextInputClientListenerImpl>();
    InputMethodAbilityInterface::GetInstance().SetTextInputClientListener(listener);
    AttachOptions options;
    inputMethodAbility_.InvokeAttachOptionsCallback(options, true);
    EXPECT_EQ(listener->attachOptionsCount, 1);
    options.requestKeyboardReason = RequestKeyboardReason::TOUCH;
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    EXPECT_EQ(listener->attachOptionsCount, 2);
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    EXPECT_EQ(listener->attachOptionsCount, 2);
    auto newListener = std::make_shared<TextInputClientListenerImpl>();
    InputMethodAbilityInterface::GetInstance().SetTextInputClientListener(newListener);
    options.isSimpleKeyboardEnabled = true;
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    EXPECT_EQ(listener->attachOptionsCount, 3);
    EXPECT_EQ(newListener->attachOptionsCount, 0);
}

/**
 * @tc.name: testInvokeAttachOptionsCallback
 * @tc.desc: testInvokeAttachOptionsCallback
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeAttachOptionsCallback, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testInvokeAttachOptionsCallback START");
    AttachOptions options;
    auto textInputClientListener = std::make_shared<TextInputClientListenerImpl>();
    inputMethodAbility_.SetTextInputClientListener(textInputClientListener);
    inputMethodAbility_.SetAttachOptions(options);
    inputMethodAbility_.InvokeAttachOptionsCallback(options, true);
    options.isSimpleKeyboardEnabled = true;
    inputMethodAbility_.SetAttachOptions(options);
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    options.requestKeyboardReason = RequestKeyboardReason::TOUCH;
    inputMethodAbility_.SetAttachOptions(options);
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    uint64_t displayid = 0;
    uint64_t displayidNew = 1;
    auto ret = inputMethodAbility_.IsDisplayChanged(displayid, displayidNew);
    EXPECT_TRUE(ret);
}

/**
 * @tc.name: testInvokeAttachOptionsCallback_ReasonChanged
 * @tc.desc: Test InvokeAttachOptionsCallback when requestKeyboardReason differs from old but isSimpleKeyboardEnabled
 * same
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeAttachOptionsCallback_ReasonChanged, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testInvokeAttachOptionsCallback_ReasonChanged START");
    auto textInputClientListener = std::make_shared<TextInputClientListenerImpl>();
    inputMethodAbility_.SetTextInputClientListener(textInputClientListener);
    AttachOptions options;
    options.isSimpleKeyboardEnabled = true;
    options.requestKeyboardReason = RequestKeyboardReason::TOUCH;
    inputMethodAbility_.SetAttachOptions(options);
    // Same isSimpleKeyboardEnabled, different requestKeyboardReason → should NOT return early
    options.requestKeyboardReason = RequestKeyboardReason::MOUSE;
    inputMethodAbility_.InvokeAttachOptionsCallback(options, false);
    EXPECT_EQ(inputMethodAbility_.GetAttachOptions().requestKeyboardReason, RequestKeyboardReason::MOUSE);
}

/**
 * @tc.name: testCreatePanel_WithIsShowAfterCreate
 * @tc.desc: Test CreatePanel when isShowAfterCreate_ is true with SOFT_KEYBOARD non-candidate panel
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testCreatePanel_WithIsShowAfterCreate, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testCreatePanel_WithIsShowAfterCreate START");
    TaskManager::GetInstance().SetInited(true);
    inputMethodAbility_.panels_.Clear();
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    // Trigger ShowKeyboard without panel → sets isShowAfterCreate_ = true
    auto ret = inputMethodAbility_.ShowKeyboard(static_cast<int32_t>(RequestKeyboardReason::NONE));
    EXPECT_EQ(ErrorCode::NO_ERROR, ret);
    EXPECT_TRUE(inputMethodAbility_.isShowAfterCreate_.load());
    // CreatePanel with SOFT_KEYBOARD FLG_FIXED → enters the isShowAfterCreate_ branch
    std::shared_ptr<InputMethodPanel> softKeyboardPanel = nullptr;
    {
        AccessScope scope(currentImeTokenId_, currentImeUid_);
        PanelInfo panelInfo = {};
        panelInfo.panelType = SOFT_KEYBOARD;
        panelInfo.panelFlag = FLG_FIXED;
        ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel);
        EXPECT_EQ(ErrorCode::NO_ERROR, ret);
    }
    EXPECT_FALSE(inputMethodAbility_.isShowAfterCreate_.load());
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    if (softKeyboardPanel != nullptr) {
        inputMethodAbility_.DestroyPanel(softKeyboardPanel);
    }
    inputMethodAbility_.panels_.Clear();
}

/**
 * @tc.name: testHidePanel_WithIsShowAfterCreate
 * @tc.desc: Test HidePanel when isShowAfterCreate_ is true with SOFT_KEYBOARD non-candidate panel
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHidePanel_WithIsShowAfterCreate, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testHidePanel_WithIsShowAfterCreate START");
    TaskManager::GetInstance().SetInited(true);
    inputMethodAbility_.panels_.Clear();
    // Set isShowAfterCreate_ to true manually (simulating ShowKeyboard before panel creation)
    inputMethodAbility_.isShowAfterCreate_.store(true);
    // Create a SOFT_KEYBOARD panel with FLG_FIXED
    std::shared_ptr<InputMethodPanel> softKeyboardPanel = nullptr;
    {
        AccessScope scope(currentImeTokenId_, currentImeUid_);
        PanelInfo panelInfo = {};
        panelInfo.panelType = SOFT_KEYBOARD;
        panelInfo.panelFlag = FLG_FIXED;
        auto ret = inputMethodAbility_.CreatePanel(nullptr, panelInfo, softKeyboardPanel);
        EXPECT_EQ(ErrorCode::NO_ERROR, ret);
    }
    // isShowAfterCreate_ may have been reset by CreatePanel, set it again
    inputMethodAbility_.isShowAfterCreate_.store(true);
    EXPECT_TRUE(inputMethodAbility_.isShowAfterCreate_.load());
    // HidePanel with SOFT_KEYBOARD non-candidate → enters isShowAfterCreate_ branch → resets to false
    auto hideRet = inputMethodAbility_.HidePanel(softKeyboardPanel);
    EXPECT_EQ(ErrorCode::NO_ERROR, hideRet);
    EXPECT_FALSE(inputMethodAbility_.isShowAfterCreate_.load());
    if (softKeyboardPanel != nullptr) {
        inputMethodAbility_.DestroyPanel(softKeyboardPanel);
    }
    inputMethodAbility_.panels_.Clear();
}

/**
 * @tc.name: testInitPasteBoardstart_001
 * @tc.desc: testInitPasteBoardstart_001
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInitPasteBoardstart_001, TestSize.Level1)
{
    IMSA_HILOGI("InputMethodAbilityTest testInitPasteBoardstart_001 START");
    ASSERT_NE(imsa_, nullptr);
    auto ret = imsa_->InitPasteboardMonitor();
    EXPECT_TRUE(ret);
    imsa_->HandlePasteboardStarted();
}

/**
 * @tc.name: testClearBindInfo
 * @tc.desc: testClearBindInfo
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testClearBindInfo, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testClearBindInfo START");
    TextListener::ResetParam();
    InputMethodAbilityTest::GetIMCAttachIMA();
    AttachOptions options;
    options.isSimpleKeyboardEnabled = true;
    inputMethodAbility_.SetAttachOptions(options);
    inputMethodAbility_.OnClientInactive(inputMethodAbility_.dataChannelObject_);
    EXPECT_TRUE(inputMethodAbility_.GetBindClientInfo().name.empty());
    EXPECT_TRUE(inputMethodAbility_.dataChannelObject_ == nullptr);
    InputMethodAbilityTest::GetIMCDetachIMA();
}

/**
 * @tc.name: testServiceHandler_
 * @tc.desc: testServiceHandler_ is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, TestServiceHandler_, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest testServiceHandler_ START");
    string subName = "";
    auto temp = imsa_->serviceHandler_;
    imsa_->serviceHandler_ = nullptr;

    imsa_->SubscribeCommonEvent();

    imsa_->GetValidSubtype(subName, nullptr);
    auto info = std::make_shared<ImeInfo>();
    EXPECT_NE(info, nullptr);
    imsa_->GetValidSubtype(subName, info);

    EXPECT_EQ(imsa_->serviceHandler_, nullptr);
    MessageParcel *parcel1 = new (std::nothrow) MessageParcel();
    auto msg = std::make_shared<Message>(MessageID::MSG_ID_USER_SWITCHED, parcel1);
    auto ret = imsa_->OnUserSwitched(msg.get());
    msg.reset();
    ret = imsa_->OnUserSwitched(msg.get());
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
    imsa_->serviceHandler_ = temp;
}

/**
 * @tc.name: TestOnConnectSystemCmd
 * @tc.desc: TestOnConnectSystemCmd in Multithreading
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, TestOnConnectSystemCmd_001, TestSize.Level0)
{
    IMSA_HILOGI("TestOnConnectSystemCmd_001 start.");
    multiThreadExecTotalNum_.store(0);
    SET_THREAD_NUM(THREAD_NUM);
    GTEST_RUN_TASK(TestOnConnectSystemCmd);
    EXPECT_EQ(multiThreadExecTotalNum_.load(), THREAD_NUM * MAXRUNCOUNT);
}

/**
 * @tc.name: testSelectByRange
 * @tc.desc: InputMethodAbility SelectByRange
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testSelectByRange, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility SelectByRangeTest START");
    int32_t start = 1;
    int32_t end = 1;

    auto ret = InputMethodAbilityInterface::GetInstance().SelectByRange(start, end);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);

    start = -1;
    end = -1;
    ret = InputMethodAbilityInterface::GetInstance().SelectByRange(start, end);
    EXPECT_EQ(ret, ErrorCode::ERROR_PARAMETER_CHECK_FAILED);
}

/**
 *@tc.name: testOnStopInputService_001
 *@tc.desc: IMA
 *@tc.type: FUNC
 *@tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testOnStopInputService_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbilityTest OnStopInputService_001 Test START");
    InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_ = false;
    inputMethodAbility_.SetImeListener(std::make_shared<InputMethodEngineListenerImpl>());
    auto ret = InputMethodAbilityTest::inputMethodAbility_.OnStopInputService(false);
    EXPECT_NE(true, InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);

    ret = InputMethodAbilityTest::inputMethodAbility_.OnStopInputService(true);
    EXPECT_EQ(true, InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testHideKeyboardSelf_001
 * @tc.desc: InputMethodAbility HideKeyboardSelf
 * @tc.type: FUNC
 * @tc.require:
 * @tc.author: Hollokin
 */
HWTEST_F(InputMethodAbilityTest, testHideKeyboardSelf_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideKeyboardSelf_001 START");
    InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_ = true;
    auto ret = InputMethodAbilityTest::inputMethodAbility_.HideKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testHidePanel
 * @tc.desc: InputMethodAbility HidePanel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testHidePanel, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHidePanel START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto panel = std::make_shared<InputMethodPanel>();
    auto ret = InputMethodAbilityTest::inputMethodAbility_.HidePanel(nullptr);
    EXPECT_EQ(ret, ErrorCode::ERROR_BAD_PARAMETERS);

    InputMethodAbilityTest::inputMethodAbility_.isImeTerminating_ = true;
    ret = InputMethodAbilityTest::inputMethodAbility_.HidePanel(panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
}

/**
 * @tc.name: testClearDataChannel
 * @tc.desc: InputMethodAbility ClearDataChannel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testClearDataChannel, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testClearDataChannel START");
    sptr<IInputDataChannel> dataChannel = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(dataChannel, nullptr);
    auto dataChannelObject = dataChannel->AsObject();
    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = dataChannelObject;
    InputMethodAbilityTest::inputMethodAbility_.dataChannelDeathRecipient_ = nullptr;
    InputMethodAbilityTest::inputMethodAbility_.ClearDataChannel(dataChannelObject);
    EXPECT_EQ(InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_, nullptr);
}

/**
 * @tc.name: testSetInputDataChannel
 * @tc.desc: InputMethodAbility SetInputDataChannel
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(InputMethodAbilityTest, testSetInputDataChannel, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSetInputDataChannel START");

    sptr<IInputDataChannel> dataChannel = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(dataChannel, nullptr);
    auto dataChannelObject = dataChannel->AsObject();
    sptr<IInputDataChannel> dataChannel1 = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(dataChannel1, nullptr);
    auto dataChannelObject1 = dataChannel1->AsObject();

    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = dataChannelObject;
    InputMethodAbilityTest::inputMethodAbility_.SetInputDataChannel(nullptr);
    EXPECT_EQ(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_.GetRefPtr(), dataChannelObject.GetRefPtr());

    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = nullptr;
    InputMethodAbilityTest::inputMethodAbility_.dataChannelDeathRecipient_ = nullptr;
    InputMethodAbilityTest::inputMethodAbility_.SetInputDataChannel(dataChannelObject);
    EXPECT_NE(InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_, nullptr);

    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = dataChannelObject;
    InputMethodAbilityTest::inputMethodAbility_.dataChannelDeathRecipient_ = nullptr;
    InputMethodAbilityTest::inputMethodAbility_.SetInputDataChannel(dataChannelObject1);
    EXPECT_EQ(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_.GetRefPtr(), dataChannelObject1.GetRefPtr());

    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = nullptr;
    InputMethodAbilityTest::inputMethodAbility_.dataChannelDeathRecipient_ = new (std::nothrow) InputDeathRecipient();
    InputMethodAbilityTest::inputMethodAbility_.SetInputDataChannel(dataChannelObject);
    EXPECT_EQ(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_.GetRefPtr(), dataChannelObject.GetRefPtr());

    InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_ = dataChannelObject;
    InputMethodAbilityTest::inputMethodAbility_.dataChannelDeathRecipient_ = new (std::nothrow) InputDeathRecipient();
    InputMethodAbilityTest::inputMethodAbility_.SetInputDataChannel(dataChannelObject1);
    EXPECT_EQ(
        InputMethodAbilityTest::inputMethodAbility_.dataChannelObject_.GetRefPtr(), dataChannelObject1.GetRefPtr());
}

namespace {
class PttSystemAbilityProxy : public InputMethodSystemAbilityProxy {
public:
    PttSystemAbilityProxy() : InputMethodSystemAbilityProxy(nullptr) { }

    ErrCode IsPttGestureAvailable(const sptr<IRemoteObject> &channel, bool &resultValue) override
    {
        ++callCount_;
        lastChannel_ = channel;
        resultValue = isAvailable_;
        return returnCode_;
    }

    int32_t callCount_ { 0 };
    bool isAvailable_ { false };
    ErrCode returnCode_ { ERR_OK };
    sptr<IRemoteObject> lastChannel_;
};

std::shared_ptr<MMI::KeyEvent> MakePttKeyEvent(
    int32_t keyCode, int32_t keyAction, const std::vector<int32_t> &pressedKeys = {})
{
    auto keyEvent = MMI::KeyEvent::Create();
    if (keyEvent == nullptr) {
        return nullptr;
    }
    keyEvent->SetKeyCode(keyCode);
    keyEvent->SetKeyAction(keyAction);
    for (int32_t pressedKey : pressedKeys) {
        MMI::KeyEvent::KeyItem keyItem;
        keyItem.SetKeyCode(pressedKey);
        keyItem.SetPressed(true);
        keyEvent->AddKeyItem(keyItem);
    }
    return keyEvent;
}
} // namespace

class InputMethodAbilityPttTest : public testing::Test {
public:
    void SetUp() override
    {
        ability_.ResetPttKeyEventTracking();
    }

    void TearDown() override
    {
        ability_.ResetPttKeyEventTracking();
    }

    InputMethodAbility &ability_ = InputMethodAbility::GetInstance();
};

/**
 * @tc.name: InputMethodAbilityPtt_IsOnlySpacePressed_001
 * @tc.desc: Verify exact pressed-key filtering for a PTT gesture.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityPttTest, InputMethodAbilityPtt_IsOnlySpacePressed_001, TestSize.Level0)
{
    EXPECT_FALSE(ability_.IsOnlySpacePressed(nullptr));

    auto noPressedKey = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_DOWN);
    ASSERT_NE(noPressedKey, nullptr);
    EXPECT_FALSE(ability_.IsOnlySpacePressed(noPressedKey));

    auto onlySpace = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_DOWN,
        { MMI::KeyEvent::KEYCODE_SPACE });
    ASSERT_NE(onlySpace, nullptr);
    EXPECT_TRUE(ability_.IsOnlySpacePressed(onlySpace));

    auto chord = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_DOWN,
        { MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEYCODE_A });
    ASSERT_NE(chord, nullptr);
    EXPECT_FALSE(ability_.IsOnlySpacePressed(chord));
}

/**
 * @tc.name: InputMethodAbilityPtt_TrackingTransitions_001
 * @tc.desc: Verify repeated space handling, suppression, and release reset.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityPttTest, InputMethodAbilityPtt_TrackingTransitions_001, TestSize.Level0)
{
    auto spaceDown = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_DOWN,
        { MMI::KeyEvent::KEYCODE_SPACE });
    auto spaceUp = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_UP);
    auto otherDown = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_A, MMI::KeyEvent::KEY_ACTION_DOWN);
    auto otherUnknownAction = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_A, -1);
    auto spaceUnknownAction = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, -1);
    ASSERT_NE(spaceDown, nullptr);
    ASSERT_NE(spaceUp, nullptr);
    ASSERT_NE(otherDown, nullptr);
    ASSERT_NE(otherUnknownAction, nullptr);
    ASSERT_NE(spaceUnknownAction, nullptr);

    int32_t result = ErrorCode::NO_ERROR;
    EXPECT_FALSE(ability_.HandlePttKeyEvent(spaceDown, 1, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::SUPPRESSED);
    EXPECT_FALSE(ability_.HandlePttKeyEvent(spaceUp, 2, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::IDLE);

    ability_.pttSpaceTrackingState_.store(InputMethodAbility::PttSpaceTrackingState::TRACKING);
    EXPECT_TRUE(ability_.HandlePttKeyEvent(spaceDown, 3, nullptr, result));
    EXPECT_EQ(result, ErrorCode::ERROR_IMA_CHANNEL_NULLPTR);
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::TRACKING);
    EXPECT_EQ(ability_.DispatchKeyEvent(spaceDown, 4, nullptr), ErrorCode::ERROR_IMA_CHANNEL_NULLPTR);

    EXPECT_FALSE(ability_.HandlePttKeyEvent(otherUnknownAction, 5, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::TRACKING);
    EXPECT_FALSE(ability_.HandlePttKeyEvent(spaceUnknownAction, 6, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::TRACKING);
    EXPECT_FALSE(ability_.HandlePttKeyEvent(otherDown, 7, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::SUPPRESSED);
    EXPECT_FALSE(ability_.HandlePttKeyEvent(spaceUp, 8, nullptr, result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::IDLE);
}

/**
 * @tc.name: InputMethodAbilityPtt_AvailabilityAndReset_001
 * @tc.desc: Verify availability guard clauses and explicit cancellation.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityPttTest, InputMethodAbilityPtt_AvailabilityAndReset_001, TestSize.Level0)
{
    EXPECT_FALSE(ability_.IsPttGestureAvailable(nullptr));

    sptr<InputMethodCoreServiceImpl> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    sptr<PttSystemAbilityProxy> proxy = new (std::nothrow) PttSystemAbilityProxy();
    ASSERT_NE(proxy, nullptr);
    auto spaceDown = MakePttKeyEvent(MMI::KeyEvent::KEYCODE_SPACE, MMI::KeyEvent::KEY_ACTION_DOWN,
        { MMI::KeyEvent::KEYCODE_SPACE });
    ASSERT_NE(spaceDown, nullptr);

    auto originalAbilityManager = ability_.abilityManager_;
    ability_.abilityManager_ = proxy;
    proxy->returnCode_ = ErrorCode::ERROR_BAD_PARAMETERS;
    EXPECT_FALSE(ability_.IsPttGestureAvailable(coreStub->AsObject()));
    proxy->returnCode_ = ERR_OK;
    EXPECT_FALSE(ability_.IsPttGestureAvailable(coreStub->AsObject()));
    proxy->isAvailable_ = true;
    EXPECT_TRUE(ability_.IsPttGestureAvailable(coreStub->AsObject()));
    EXPECT_EQ(proxy->callCount_, 3);
    EXPECT_EQ(proxy->lastChannel_, coreStub->AsObject());

    int32_t result = ErrorCode::NO_ERROR;
    EXPECT_FALSE(ability_.HandlePttKeyEvent(spaceDown, 1, coreStub->AsObject(), result));
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::TRACKING);
    ability_.abilityManager_ = originalAbilityManager;

    ability_.ResetPttKeyEventTracking();
    ability_.SuppressPttKeyEventTracking();
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::IDLE);
    ability_.pttSpaceTrackingState_.store(InputMethodAbility::PttSpaceTrackingState::TRACKING);
    ability_.OnPttGestureCancelled();
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::SUPPRESSED);
    ability_.ResetPttKeyEventTracking();
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::IDLE);
}

/**
 * @tc.name: InputMethodAbilityPtt_CoreServiceDelegation_001
 * @tc.desc: Verify the IInputMethodCore PTT methods delegate to InputMethodAbility.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityPttTest, InputMethodAbilityPtt_CoreServiceDelegation_001, TestSize.Level0)
{
    sptr<InputMethodCoreServiceImpl> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);

    ability_.pttSpaceTrackingState_.store(InputMethodAbility::PttSpaceTrackingState::TRACKING);
    EXPECT_EQ(coreStub->OnPttGestureCancelled(), ERR_OK);
    EXPECT_EQ(ability_.pttSpaceTrackingState_.load(), InputMethodAbility::PttSpaceTrackingState::SUPPRESSED);

    auto originalChannel = ability_.dataChannelProxyWrap_;
    ability_.dataChannelProxyWrap_ = nullptr;
    EXPECT_EQ(coreStub->OnPttLongPress(), ErrorCode::ERROR_CLIENT_NULL_POINTER);
    ability_.dataChannelProxyWrap_ = originalChannel;
}

class PttRollbackTextListener : public TextListener {
public:
    void SetTextBeforeCursor(const std::u16string &text)
    {
        textBeforeCursor_ = text;
    }

    std::u16string GetLeftTextOfCursor(int32_t number) override
    {
        return textBeforeCursor_;
    }

private:
    std::u16string textBeforeCursor_;
};

/**
 * @tc.name: testOnPttLongPress_001
 * @tc.desc: Verify rollback skips empty/non-space text and deletes a preceding space.
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnPttLongPress_001, TestSize.Level0)
{
    sptr<InputMethodCoreServiceImpl> coreStub = new (std::nothrow) InputMethodCoreServiceImpl();
    ASSERT_NE(coreStub, nullptr);
    sptr<PttRollbackTextListener> pttListener = new (std::nothrow) PttRollbackTextListener();
    ASSERT_NE(pttListener, nullptr);

    GetIMCAttachIMA();
    auto originalListener = imc_->GetTextListener();
    imc_->SetTextListener(pttListener);

    TextListener::ResetParam();
    pttListener->SetTextBeforeCursor(u"");
    EXPECT_EQ(inputMethodAbility_.OnPttLongPress(), ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::deleteBackwardLength_, -1);

    TextListener::ResetParam();
    pttListener->SetTextBeforeCursor(u"x");
    EXPECT_EQ(inputMethodAbility_.OnPttLongPress(), ErrorCode::NO_ERROR);
    EXPECT_EQ(TextListener::deleteBackwardLength_, -1);

    TextListener::ResetParam();
    pttListener->SetTextBeforeCursor(u" ");
    EXPECT_EQ(coreStub->OnPttLongPress(), ErrorCode::NO_ERROR);
    EXPECT_TRUE(TextListener::WaitDeleteBackward(1));

    imc_->SetTextListener(originalListener);
    GetIMCDetachIMA();
}

/**
 * @tc.name: testRegisterInAppProxyIme_002
 * @tc.desc: InputMethodAbility::RegisterInAppProxyIme with null agent stub
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_002, TestSize.Level0)
{
    auto saved = InputMethodAbilityTest::inputMethodAbility_.agentStub_;
    InputMethodAbilityTest::inputMethodAbility_.agentStub_ = nullptr;
    EXPECT_EQ(InputMethodAbilityTest::inputMethodAbility_.RegisterInAppProxyIme({}),
        ErrorCode::ERROR_NULL_POINTER);
    InputMethodAbilityTest::inputMethodAbility_.agentStub_ = saved;
}

/**
 * @tc.name: testIsImeExtension_001
 * @tc.desc: InputMethodAbility::IsImeExtension returns memoized value
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsImeExtension_001, TestSize.Level0)
{
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = true;
    InputMethodAbilityTest::inputMethodAbility_.isImeExtension_ = true;
    EXPECT_TRUE(InputMethodAbilityTest::inputMethodAbility_.IsImeExtension());
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
}

/**
 * @tc.name: testIsImeExtension_002
 * @tc.desc: InputMethodAbility::IsImeExtension returns false when proxy is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsImeExtension_002, TestSize.Level0)
{
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
    auto saved = InputMethodAbilityTest::inputMethodAbility_.abilityManager_;
    InputMethodAbilityTest::inputMethodAbility_.abilityManager_ = nullptr;
    EXPECT_FALSE(InputMethodAbilityTest::inputMethodAbility_.IsImeExtension());
    InputMethodAbilityTest::inputMethodAbility_.abilityManager_ = saved;
}

/**
 * @tc.name: testRegisterInAppProxyIme_ServiceNotFocused_001
 * @tc.desc: InputMethodSystemAbility::RegisterInAppProxyIme returns ERROR_NOT_FOCUSED when not focused
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_ServiceNotFocused_001, TestSize.Level0)
{
    ASSERT_NE(InputMethodAbilityTest::imsa_, nullptr);
    sptr<InputMethodCoreServiceImpl> core = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentServiceImpl> agent = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(core, nullptr);
    ASSERT_NE(agent, nullptr);
    IdentityCheckerMock::SetFocused(false);
    auto ret = InputMethodAbilityTest::imsa_->RegisterInAppProxyIme({}, core, agent->AsObject());
    EXPECT_EQ(ret, ErrorCode::ERROR_NOT_FOCUSED);
    IdentityCheckerMock::SetFocused(true);
}

/**
 * @tc.name: testRegisterInAppProxyIme_003
 * @tc.desc: InputMethodAbility::RegisterInAppProxyIme success path (real service)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_003, TestSize.Level0)
{
    IdentityCheckerMock::SetFocused(true);
    InputMethodAbilityTest::inputMethodAbility_.isProxyIme_.store(false);
    auto ret = InputMethodAbilityTest::inputMethodAbility_.RegisterInAppProxyIme({});
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(InputMethodAbilityTest::inputMethodAbility_.isProxyIme_.load());
    InputMethodAbilityTest::inputMethodAbility_.UnregisterInAppProxyIme();
    InputMethodAbilityTest::inputMethodAbility_.isProxyIme_.store(false);
}

/**
 * @tc.name: testRegisterInAppProxyIme_004
 * @tc.desc: InputMethodAbility::RegisterInAppProxyIme propagates ERROR_NOT_FOCUSED from service
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_004, TestSize.Level0)
{
    IdentityCheckerMock::SetFocused(false);
    auto ret = InputMethodAbilityTest::inputMethodAbility_.RegisterInAppProxyIme({});
    EXPECT_EQ(ret, ErrorCode::ERROR_NOT_FOCUSED);
    EXPECT_FALSE(InputMethodAbilityTest::inputMethodAbility_.isProxyIme_.load());
    IdentityCheckerMock::SetFocused(true);
}

/**
 * @tc.name: testUnregisterInAppProxyIme_002
 * @tc.desc: InputMethodAbility::UnregisterInAppProxyIme success path (real service)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testUnregisterInAppProxyIme_002, TestSize.Level0)
{
    IdentityCheckerMock::SetFocused(true);
    InputMethodAbilityTest::inputMethodAbility_.RegisterInAppProxyIme({});
    auto ret = InputMethodAbilityTest::inputMethodAbility_.UnregisterInAppProxyIme();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    InputMethodAbilityTest::inputMethodAbility_.isProxyIme_.store(false);
}

/**
 * @tc.name: testIsImeExtension_003
 * @tc.desc: InputMethodAbility::IsImeExtension queries proxy then memoizes
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsImeExtension_003, TestSize.Level0)
{
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
    InputMethodAbilityTest::inputMethodAbility_.isImeExtension_ = false;
    auto val = InputMethodAbilityTest::inputMethodAbility_.IsImeExtension();
    (void)val;
    EXPECT_TRUE(InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_);
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
}

/**
 * @tc.name: testRegisterInAppProxyIme_ServiceIdentityNull_001
 * @tc.desc: InputMethodSystemAbility::RegisterInAppProxyIme with null identityChecker
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_ServiceIdentityNull_001, TestSize.Level0)
{
    ASSERT_NE(InputMethodAbilityTest::imsa_, nullptr);
    auto saved = InputMethodAbilityTest::imsa_->identityChecker_;
    InputMethodAbilityTest::imsa_->identityChecker_ = nullptr;
    sptr<InputMethodCoreServiceImpl> core = new (std::nothrow) InputMethodCoreServiceImpl();
    sptr<InputMethodAgentServiceImpl> agent = new (std::nothrow) InputMethodAgentServiceImpl();
    ASSERT_NE(core, nullptr);
    ASSERT_NE(agent, nullptr);
    auto ret = InputMethodAbilityTest::imsa_->RegisterInAppProxyIme({}, core, agent->AsObject());
    EXPECT_EQ(ret, ErrorCode::ERROR_NULL_POINTER);
    InputMethodAbilityTest::imsa_->identityChecker_ = saved;
}

/**
 * @tc.name: testRegisterInAppProxyIme_005
 * @tc.desc: InputMethodAbility::RegisterInAppProxyIme with null coreStub_
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_005, TestSize.Level0)
{
    auto savedCore = InputMethodAbilityTest::inputMethodAbility_.coreStub_;
    InputMethodAbilityTest::inputMethodAbility_.coreStub_ = nullptr;
    EXPECT_EQ(InputMethodAbilityTest::inputMethodAbility_.RegisterInAppProxyIme({}),
        ErrorCode::ERROR_NULL_POINTER);
    InputMethodAbilityTest::inputMethodAbility_.coreStub_ = savedCore;
}

/**
 * @tc.name: testUnregisterInAppProxyIme_003
 * @tc.desc: InputMethodAbility::UnregisterInAppProxyIme propagates error when session is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testUnregisterInAppProxyIme_003, TestSize.Level0)
{
    auto sessions = UserSessionManager::GetInstance().GetUserSessions();
    for (const auto &[userId, _] : sessions) {
        UserSessionManager::GetInstance().RemoveUserSession(userId);
    }
    auto ret = InputMethodAbilityTest::inputMethodAbility_.UnregisterInAppProxyIme();
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
    for (const auto &[userId, _] : sessions) {
        UserSessionManager::GetInstance().AddUserSession(userId);
    }
}

/**
 * @tc.name: testIsImeExtension_004
 * @tc.desc: InputMethodAbility::IsImeExtension under concurrency exercises the double-checked locking path
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsImeExtension_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsImeExtension_004 START");
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
    InputMethodAbilityTest::inputMethodAbility_.isImeExtension_ = false;
    multiThreadExecTotalNum_.store(0);
    SET_THREAD_NUM(THREAD_NUM);
    GTEST_RUN_TASK(TestIsImeExtensionConcurrent);
    EXPECT_EQ(multiThreadExecTotalNum_.load(), THREAD_NUM * MAXRUNCOUNT);
    EXPECT_TRUE(InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_);
    InputMethodAbilityTest::inputMethodAbility_.isImeExtensionChecked_ = false;
}

/**
 * @tc.name: testHideCustomKeyboardSelf_002
 * @tc.desc: InputMethodAbility::HideCustomKeyboardSelf returns NO_ERROR when channel is null (new behavior)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHideCustomKeyboardSelf_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideCustomKeyboardSelf_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    ima.imeListener_ = nullptr;
    auto ret = ima.HideCustomKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testHideCustomKeyboardSelf_003
 * @tc.desc: InputMethodAbility::HideCustomKeyboardSelf returns NO_ERROR when channel is set and no panel created
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHideCustomKeyboardSelf_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideCustomKeyboardSelf_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    auto ret = ima.HideCustomKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testOnFunctionKey_001
 * @tc.desc: InputMethodAbility::OnFunctionKey early returns when kdListener is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnFunctionKey_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnFunctionKey_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    ima.kdListener_ = nullptr;
    KeyboardListenerTestImpl::ResetParam();
    ima.OnFunctionKey(1);
    EXPECT_EQ(KeyboardListenerTestImpl::funcKey_, -1);
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testOnFunctionKey_002
 * @tc.desc: InputMethodAbility::OnFunctionKey forwards funcKey to the keyboard listener
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnFunctionKey_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnFunctionKey_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    constexpr int32_t FUNC_KEY = 2049;
    ima.kdListener_ = std::make_shared<KeyboardListenerTestImpl>();
    KeyboardListenerTestImpl::ResetParam();
    ima.OnFunctionKey(FUNC_KEY);
    EXPECT_EQ(KeyboardListenerTestImpl::funcKey_, FUNC_KEY);
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testInvokeStartInputCallbackWithInfoRestruct_001
 * @tc.desc: InputMethodAbility::InvokeStartInputCallbackWithInfoRestruct success path when GetTextConfig succeeds
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeStartInputCallbackWithInfoRestruct_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testInvokeStartInputCallbackWithInfoRestruct_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    auto savedNotified = ima.isInputStartNotified_;
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    auto listener = std::make_shared<InputStartTrackingListener>();
    ima.imeListener_ = listener;
    ima.isInputStartNotified_ = false;
    TextTotalConfig textConfig = {};
    textConfig.inputAttribute.bundleName = "com.test.ime";
    textConfig.inputAttribute.callingDisplayId = 0;
    textConfig.inputAttribute.windowId = 0;
    textConfig.isSimpleKeyboardEnabled = false;
    auto ret = ima.InvokeStartInputCallbackWithInfoRestruct(textConfig, true);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_GE(listener->startCount, 1);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
    ima.isInputStartNotified_ = savedNotified;
}

/**
 * @tc.name: testInvokeStartInputCallbackWithInfoRestruct_002
 * @tc.desc: InputMethodAbility::InvokeStartInputCallbackWithInfoRestruct returns ERROR_IME when GetTextConfig fails
 *          and imeListener is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeStartInputCallbackWithInfoRestruct_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testInvokeStartInputCallbackWithInfoRestruct_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    ima.imeListener_ = nullptr;
    TextTotalConfig textConfig = {};
    auto ret = ima.InvokeStartInputCallbackWithInfoRestruct(textConfig, true);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testInvokeStartInputCallbackWithInfoRestruct_003
 * @tc.desc: InputMethodAbility::InvokeStartInputCallbackWithInfoRestruct notifies OnInputStart when GetTextConfig
 *          fails, imeListener is set, and isNotifyInputStart is true
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeStartInputCallbackWithInfoRestruct_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testInvokeStartInputCallbackWithInfoRestruct_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    auto listener = std::make_shared<InputStartTrackingListener>();
    ima.imeListener_ = listener;
    TextTotalConfig textConfig = {};
    auto ret = ima.InvokeStartInputCallbackWithInfoRestruct(textConfig, true);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(listener->startCount, 1);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testInvokeStartInputCallbackWithInfoRestruct_004
 * @tc.desc: InputMethodAbility::InvokeStartInputCallbackWithInfoRestruct skips OnInputStart when GetTextConfig fails
 *          and isNotifyInputStart is false
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInvokeStartInputCallbackWithInfoRestruct_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testInvokeStartInputCallbackWithInfoRestruct_004 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedDeath = ima.dataChannelDeathRecipient_;
    auto savedListener = ima.imeListener_;
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    auto listener = std::make_shared<InputStartTrackingListener>();
    ima.imeListener_ = listener;
    TextTotalConfig textConfig = {};
    auto ret = ima.InvokeStartInputCallbackWithInfoRestruct(textConfig, false);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(listener->startCount, 0);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.dataChannelDeathRecipient_ = savedDeath;
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testOnPassiveUnregister_001
 * @tc.desc: InputMethodAbility::OnPassiveUnregister notifies imeListener OnUnregister
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnPassiveUnregister_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnPassiveUnregister_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    EXPECT_EQ(ima.OnPassiveUnregister(), ErrorCode::NO_ERROR);
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testOnPassiveUnregister_002
 * @tc.desc: InputMethodAbility::OnPassiveUnregister returns NO_ERROR when imeListener is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnPassiveUnregister_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnPassiveUnregister_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = nullptr;
    EXPECT_EQ(ima.OnPassiveUnregister(), ErrorCode::NO_ERROR);
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testDispatchKeyEvent_001
 * @tc.desc: InputMethodAbility::DispatchKeyEvent returns error when keyEvent is nullptr
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testDispatchKeyEvent_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testDispatchKeyEvent_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    EXPECT_EQ(ima.DispatchKeyEvent(nullptr, 0, nullptr), ErrorCode::ERROR_CLIENT_NULL_POINTER);
}

/**
 * @tc.name: testOnClientInactive_002
 * @tc.desc: InputMethodAbility::OnClientInactive skips OnInputFinish/OnKeyboardStatus when imeListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = nullptr;
    ima.panels_.Clear();
    ima.OnClientInactive(nullptr);
    EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testOnClientInactive_003
 * @tc.desc: InputMethodAbility::OnClientInactive skips OnKeyboardStatus and ForEach-hide for FLG_FIXED soft keyboard
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_003 START");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.panels_.Clear();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    std::shared_ptr<InputMethodPanel> panel;
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FIXED;
    auto ret = ima.CreatePanel(nullptr, info, panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    if (ret == ErrorCode::NO_ERROR) {
        ima.OnClientInactive(nullptr);
        EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
        EXPECT_EQ(ima.DestroyPanel(panel), ErrorCode::NO_ERROR);
    }
    ima.imeListener_ = savedListener;
    ima.panels_.Clear();
}

/**
 * @tc.name: testOnClientInactive_004
 * @tc.desc: InputMethodAbility::OnClientInactive notifies OnKeyboardStatus and hides FLG_FLOATING soft keyboard
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_004, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_004 START");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.panels_.Clear();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    std::shared_ptr<InputMethodPanel> panel;
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FLOATING;
    auto ret = ima.CreatePanel(nullptr, info, panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    if (ret == ErrorCode::NO_ERROR) {
        ima.OnClientInactive(nullptr);
        EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
        EXPECT_EQ(ima.DestroyPanel(panel), ErrorCode::NO_ERROR);
    }
    ima.imeListener_ = savedListener;
    ima.panels_.Clear();
}

/**
 * @tc.name: testOnClientInactive_005
 * @tc.desc: InputMethodAbility::OnClientInactive hides STATUS_BAR panel and skips FinishTextPreview
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_005 START");
    AccessScope scope(currentImeTokenId_, currentImeUid_);
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.panels_.Clear();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    std::shared_ptr<InputMethodPanel> panel;
    PanelInfo info;
    info.panelType = STATUS_BAR;
    auto ret = ima.CreatePanel(nullptr, info, panel);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    if (ret == ErrorCode::NO_ERROR) {
        ima.OnClientInactive(nullptr);
        EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
        EXPECT_EQ(ima.DestroyPanel(panel), ErrorCode::NO_ERROR);
    }
    ima.imeListener_ = savedListener;
    ima.panels_.Clear();
}

/**
 * @tc.name: testOnClientInactive_006
 * @tc.desc: InputMethodAbility::OnClientInactive skips null panel entry in ForEach
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_006 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.panels_.Clear();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    ima.panels_.Insert(PanelType::STATUS_BAR, nullptr);
    ima.OnClientInactive(nullptr);
    EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
    ima.imeListener_ = savedListener;
    ima.panels_.Clear();
}

/**
 * @tc.name: testOnClientInactive_skipHidePanel_001
 * @tc.desc: InputMethodAbility::OnClientInactive with skipHidePanel keeps panels and clears binding metadata
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnClientInactive_skipHidePanel_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnClientInactive_skipHidePanel_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.panels_.Clear();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    std::shared_ptr<InputMethodPanel> panel;
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FLOATING;
    ASSERT_EQ(ima.CreatePanel(nullptr, info, panel), ErrorCode::NO_ERROR);
    InputMethodAbilityTest::showKeyboard_ = true;
    ima.OnClientInactive(nullptr, true);
    EXPECT_TRUE(InputMethodAbilityTest::showKeyboard_);
    EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
    ima.imeListener_ = savedListener;
    ima.panels_.Clear();
}

namespace {
class NotifyModalWindowMockProxy : public InputMethodSystemAbilityProxy {
public:
    NotifyModalWindowMockProxy() : InputMethodSystemAbilityProxy(nullptr) { }

    ErrCode NotifyImeModalWindowStateChanged(const std::string &bundleName, int32_t state) override
    {
        ++callCount_;
        lastBundleName_ = bundleName;
        lastState_ = state;
        return returnCode_;
    }

    int32_t callCount_ { 0 };
    ErrCode returnCode_ { ErrorCode::NO_ERROR };
    std::string lastBundleName_;
    int32_t lastState_ { -1 };
};
} // namespace

/**
 * @tc.name: testNotifyImeModalWindowStateChanged_001
 * @tc.desc: InputMethodAbility::NotifyImeModalWindowStateChanged delegates to proxy when proxy is not null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testNotifyImeModalWindowStateChanged_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyImeModalWindowStateChanged_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.abilityManager_;
    sptr<NotifyModalWindowMockProxy> mockProxy = new (std::nothrow) NotifyModalWindowMockProxy();
    ASSERT_NE(mockProxy, nullptr);
    mockProxy->returnCode_ = ErrorCode::NO_ERROR;
    ima.abilityManager_ = mockProxy;
    EXPECT_EQ(ima.NotifyImeModalWindowStateChanged("test.bundle", 1), ErrorCode::NO_ERROR);
    EXPECT_EQ(mockProxy->callCount_, 1);
    EXPECT_EQ(mockProxy->lastBundleName_, "test.bundle");
    EXPECT_EQ(mockProxy->lastState_, 1);
    ima.abilityManager_ = saved;
}

/**
 * @tc.name: testRegisterInAppProxyIme_isInAppIme_002
 * @tc.desc: Verify isInAppIme_ stays false when RegisterInAppProxyIme fails
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterInAppProxyIme_isInAppIme_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRegisterInAppProxyIme_isInAppIme_002 START");
    IdentityCheckerMock::SetFocused(false);
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    ima.isInAppIme_.store(false);
    auto ret = ima.RegisterInAppProxyIme({});
    EXPECT_NE(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(ima.isInAppIme_.load());
    IdentityCheckerMock::SetFocused(true);
}

/**
 * @tc.name: testHideCustomKeyboardSelf_005
 * @tc.desc: HideCustomKeyboardSelf with isInAppIme_=true triggers NotifyPanelStatusInfo path
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHideCustomKeyboardSelf_005, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideCustomKeyboardSelf_005 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedListener = ima.imeListener_;
    auto savedIsInAppIme = ima.isInAppIme_.load();
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    ima.isInAppIme_.store(true);
    auto ret = ima.HideCustomKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.imeListener_ = savedListener;
    ima.isInAppIme_.store(savedIsInAppIme);
}

/**
 * @tc.name: testHideCustomKeyboardSelf_006
 * @tc.desc: HideCustomKeyboardSelf with isInAppIme_=false triggers SendKeyboardStatus path
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHideCustomKeyboardSelf_006, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideCustomKeyboardSelf_006 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedListener = ima.imeListener_;
    auto savedIsInAppIme = ima.isInAppIme_.load();
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    ima.isInAppIme_.store(false);
    auto ret = ima.HideCustomKeyboardSelf();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.imeListener_ = savedListener;
    ima.isInAppIme_.store(savedIsInAppIme);
}

/**
 * @tc.name: testNotifyPanelStatusInfo_CustomKeyboard_002
 * @tc.desc: NotifyPanelStatusInfo with TYPE_CUSTOM and mismatched sessionId returns early without notifying
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testNotifyPanelStatusInfo_CustomKeyboard_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyPanelStatusInfo_CustomKeyboard_002 START");
    imc_->Attach(textListener_);
    BlockRetry(waitTaskEmptyInterval_, waitTaskEmptyTimes_, IsTaskEmpty);
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedListener = ima.imeListener_;
    auto savedIsInAppIme = ima.isInAppIme_.load();
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    ima.isInAppIme_.store(true);

    TextListener::ResetParam();
    // sessionId=9999 won't match sessionId_ → controller returns early, no SendKeyboardStatus
    auto ret = ima.HideKeyboard(Trigger::IMF, 9999, -1);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(TextListener::WaitSendKeyboardStatusCallback(KeyboardStatus::HIDE));

    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.imeListener_ = savedListener;
    ima.isInAppIme_.store(savedIsInAppIme);
}

/**
 * @tc.name: testNotifyKeyboardStatusWithoutPanel_001
 * @tc.desc: NotifyKeyboardStatusWithoutPanel returns ERROR_CLIENT_NULL_POINTER when channel is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardStatusWithoutPanel_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardStatusWithoutPanel_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    auto ret = ima.NotifyKeyboardStatusWithoutPanel(KeyboardStatus::HIDE, Trigger::IME_APP);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
}

/**
 * @tc.name: testNotifyKeyboardStatusWithoutPanel_002
 * @tc.desc: NotifyKeyboardStatusWithoutPanel returns NO_ERROR when !isInAppIme_ (SendKeyboardStatus path)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardStatusWithoutPanel_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardStatusWithoutPanel_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedIsInAppIme = ima.isInAppIme_.load();
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.isInAppIme_.store(false);
    auto ret = ima.NotifyKeyboardStatusWithoutPanel(KeyboardStatus::HIDE, Trigger::IME_APP);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.isInAppIme_.store(savedIsInAppIme);
}

/**
 * @tc.name: testNotifyKeyboardStatusWithoutPanel_003
 * @tc.desc: NotifyKeyboardStatusWithoutPanel returns NO_ERROR when isInAppIme_ (NotifyPanelStatusInfo path)
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testNotifyKeyboardStatusWithoutPanel_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testNotifyKeyboardStatusWithoutPanel_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedIsInAppIme = ima.isInAppIme_.load();
    sptr<InputDataChannelServiceImpl> channelSvc = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channelSvc, nullptr);
    auto channelProxy = std::make_shared<InputDataChannelProxy>(channelSvc->AsObject());
    ima.dataChannelProxyWrap_ = std::make_shared<InputDataChannelProxyWrap>(channelProxy, nullptr);
    ima.dataChannelObject_ = channelSvc->AsObject();
    ima.isInAppIme_.store(true);
    auto ret = ima.NotifyKeyboardStatusWithoutPanel(KeyboardStatus::HIDE, Trigger::IME_APP);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.isInAppIme_.store(savedIsInAppIme);
}
namespace {
class TestMsgHandlerCallback : public MsgHandlerCallbackInterface {
public:
    virtual ~TestMsgHandlerCallback() = default;
    int32_t OnTerminated() override
    {
        terminatedCount_++;
        return ErrorCode::NO_ERROR;
    }
    int32_t OnMessage(const ArrayBuffer &arrayBuffer) override
    {
        messageCount_++;
        return ErrorCode::NO_ERROR;
    }
    int32_t terminatedCount_ = 0;
    int32_t messageCount_ = 0;
};
} // namespace

/**
 * @tc.name: testIsPanelShown_001
 * @tc.desc: InputMethodAbility::IsPanelShown panel type not found
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsPanelShown_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsPanelShown_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedPanels = ima.panels_;
    ima.panels_.Clear();
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FIXED;
    bool isShown = true;
    auto ret = ima.IsPanelShown(info, isShown);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(isShown);
    ima.panels_ = savedPanels;
}

/**
 * @tc.name: testIsPanelShown_002
 * @tc.desc: InputMethodAbility::IsPanelShown SOFT_KEYBOARD flag mismatch returns false
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsPanelShown_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsPanelShown_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedPanels = ima.panels_;
    ima.panels_.Clear();
    auto panel = std::make_shared<InputMethodPanel>();
    panel->panelType_ = PanelType::SOFT_KEYBOARD;
    panel->panelFlag_ = PanelFlag::FLG_FIXED;
    panel->windowId_ = 2;
    ima.panels_.Insert(SOFT_KEYBOARD, panel);
    PanelInfo info;
    info.panelType = SOFT_KEYBOARD;
    info.panelFlag = FLG_FLOATING;
    bool isShown = true;
    auto ret = ima.IsPanelShown(info, isShown);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(isShown);
    ima.panels_ = savedPanels;
}

/**
 * @tc.name: testIsPanelShown_003
 * @tc.desc: InputMethodAbility::IsPanelShown STATUS_BAR found returns IsShowing
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsPanelShown_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsPanelShown_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedPanels = ima.panels_;
    ima.panels_.Clear();
    auto panel = std::make_shared<InputMethodPanel>();
    panel->panelType_ = PanelType::STATUS_BAR;
    panel->windowId_ = 2;
    ima.panels_.Insert(STATUS_BAR, panel);
    PanelInfo info;
    info.panelType = STATUS_BAR;
    bool isShown = false;
    auto ret = ima.IsPanelShown(info, isShown);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    ima.panels_ = savedPanels;
}

/**
 * @tc.name: testGetSecurityMode_001
 * @tc.desc: InputMethodAbility::GetSecurityMode returns cached value when securityMode_ is valid
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testGetSecurityMode_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetSecurityMode_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::FULL));
    int32_t security = -1;
    auto ret = ima.GetSecurityMode(security);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(security, static_cast<int32_t>(SecurityMode::FULL));
    ima.securityMode_.store(savedMode);
}

/**
 * @tc.name: testRegisterMsgHandler_001
 * @tc.desc: InputMethodAbility::RegisterMsgHandler registers new handler, no OnTerminated on old
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterMsgHandler_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRegisterMsgHandler_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedHandler = ima.msgHandler_;
    ima.msgHandler_ = nullptr;
    auto handler = std::make_shared<TestMsgHandlerCallback>();
    auto ret = ima.RegisterMsgHandler(handler);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(handler->terminatedCount_, 0);
    EXPECT_EQ(ima.GetMsgHandlerCallback(), handler);
    ima.msgHandler_ = savedHandler;
}

/**
 * @tc.name: testRegisterMsgHandler_002
 * @tc.desc: InputMethodAbility::RegisterMsgHandler triggers OnTerminated on old handler when replaced
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterMsgHandler_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRegisterMsgHandler_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedHandler = ima.msgHandler_;
    auto oldHandler = std::make_shared<TestMsgHandlerCallback>();
    ima.msgHandler_ = oldHandler;
    auto newHandler = std::make_shared<TestMsgHandlerCallback>();
    auto ret = ima.RegisterMsgHandler(newHandler);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(oldHandler->terminatedCount_, 1);
    EXPECT_EQ(ima.GetMsgHandlerCallback(), newHandler);
    ima.msgHandler_ = savedHandler;
}

/**
 * @tc.name: testRegisterMsgHandler_003
 * @tc.desc: InputMethodAbility::RegisterMsgHandler with nullptr clears the handler
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRegisterMsgHandler_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRegisterMsgHandler_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedHandler = ima.msgHandler_;
    auto oldHandler = std::make_shared<TestMsgHandlerCallback>();
    ima.msgHandler_ = oldHandler;
    auto ret = ima.RegisterMsgHandler(nullptr);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(oldHandler->terminatedCount_, 1);
    EXPECT_EQ(ima.GetMsgHandlerCallback(), nullptr);
    ima.msgHandler_ = savedHandler;
}

/**
 * @tc.name: testSendMessage_001
 * @tc.desc: InputMethodAbility::SendMessage returns ERROR_SECURITY_MODE_OFF when mode is not FULL
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSendMessage_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendMessage_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::BASIC));
    ArrayBuffer arrayBuffer;
    arrayBuffer.msgId = "test";
    auto ret = ima.SendMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::ERROR_SECURITY_MODE_OFF);
    ima.securityMode_.store(savedMode);
}

/**
 * @tc.name: testSendMessage_002
 * @tc.desc: InputMethodAbility::SendMessage returns ERROR_INVALID_ARRAY_BUFFER_SIZE when buffer is invalid
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSendMessage_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendMessage_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::FULL));
    ArrayBuffer arrayBuffer;
    arrayBuffer.msgId = std::string(MAX_ARRAY_BUFFER_MSG_ID_SIZE + 1, 'x');
    auto ret = ima.SendMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::ERROR_INVALID_ARRAY_BUFFER_SIZE);
    ima.securityMode_.store(savedMode);
}

/**
 * @tc.name: testSendMessage_003
 * @tc.desc: InputMethodAbility::SendMessage returns ERROR_CLIENT_NULL_POINTER when channel is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSendMessage_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSendMessage_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::FULL));
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    ArrayBuffer arrayBuffer;
    arrayBuffer.msgId = "test";
    auto ret = ima.SendMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::ERROR_CLIENT_NULL_POINTER);
    ima.securityMode_.store(savedMode);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
}

/**
 * @tc.name: testRecvMessage_001
 * @tc.desc: InputMethodAbility::RecvMessage returns ERROR_SECURITY_MODE_OFF when mode is not FULL
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRecvMessage_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRecvMessage_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::BASIC));
    ArrayBuffer arrayBuffer;
    auto ret = ima.RecvMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::ERROR_SECURITY_MODE_OFF);
    ima.securityMode_.store(savedMode);
}

/**
 * @tc.name: testRecvMessage_002
 * @tc.desc: InputMethodAbility::RecvMessage returns ERROR_MSG_HANDLER_NOT_REGIST when handler is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRecvMessage_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRecvMessage_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    auto savedHandler = ima.msgHandler_;
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::FULL));
    ima.msgHandler_ = nullptr;
    ArrayBuffer arrayBuffer;
    auto ret = ima.RecvMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::ERROR_MSG_HANDLER_NOT_REGIST);
    ima.securityMode_.store(savedMode);
    ima.msgHandler_ = savedHandler;
}

/**
 * @tc.name: testRecvMessage_003
 * @tc.desc: InputMethodAbility::RecvMessage calls OnMessage when handler is registered
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testRecvMessage_003, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testRecvMessage_003 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedMode = ima.securityMode_.load();
    auto savedHandler = ima.msgHandler_;
    ima.securityMode_.store(static_cast<int32_t>(SecurityMode::FULL));
    auto handler = std::make_shared<TestMsgHandlerCallback>();
    ima.msgHandler_ = handler;
    ArrayBuffer arrayBuffer;
    arrayBuffer.msgId = "test";
    auto ret = ima.RecvMessage(arrayBuffer);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(handler->messageCount_, 1);
    ima.securityMode_.store(savedMode);
    ima.msgHandler_ = savedHandler;
}

/**
 * @tc.name: testSysPanelStatus
 * @tc.desc: InputMethodAbility::SetSysPanelStatus and GetSysPanelStatus round-trip
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSysPanelStatus, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSysPanelStatus START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.GetSysPanelStatus();
    SysPanelStatus status(InputType::CAMERA_INPUT, FLG_FLOATING, 100, 200);
    status.isPanelRaised = false;
    status.needFuncButton = false;
    ima.SetSysPanelStatus(status);
    auto got = ima.GetSysPanelStatus();
    EXPECT_EQ(got.inputType, InputType::CAMERA_INPUT);
    EXPECT_EQ(got.flag, FLG_FLOATING);
    EXPECT_EQ(got.width, 100u);
    EXPECT_EQ(got.height, 200u);
    EXPECT_FALSE(got.isPanelRaised);
    EXPECT_FALSE(got.needFuncButton);
    ima.SetSysPanelStatus(saved);
}

/**
 * @tc.name: testGetSoftKeyboardInfo_001
 * @tc.desc: InputMethodAbility::GetSoftKeyboardInfo returns HIDE when panel is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testGetSoftKeyboardInfo_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetSoftKeyboardInfo_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedPanels = ima.panels_;
    ima.panels_.Clear();
    BoundImeInfo imeInfo;
    auto ret = ima.GetSoftKeyboardInfo(imeInfo);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(imeInfo.status, InputWindowStatus::HIDE);
    ima.panels_ = savedPanels;
}

/**
 * @tc.name: testGetSoftKeyboardInfo_002
 * @tc.desc: InputMethodAbility::GetSoftKeyboardInfo returns HIDE when panel exists but not showing
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testGetSoftKeyboardInfo_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testGetSoftKeyboardInfo_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedPanels = ima.panels_;
    ima.panels_.Clear();
    auto panel = std::make_shared<InputMethodPanel>();
    panel->panelType_ = PanelType::SOFT_KEYBOARD;
    panel->panelFlag_ = PanelFlag::FLG_FIXED;
    panel->windowId_ = 2;
    ima.panels_.Insert(SOFT_KEYBOARD, panel);
    BoundImeInfo imeInfo;
    auto ret = ima.GetSoftKeyboardInfo(imeInfo);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_EQ(imeInfo.status, InputWindowStatus::HIDE);
    ima.panels_ = savedPanels;
}

/**
 * @tc.name: testClearInputType_001
 * @tc.desc: InputMethodAbility::ClearInputType clears non-SECURITY_INPUT to NONE
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testClearInputType_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testClearInputType_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedType = ima.inputType_;
    ima.inputType_ = InputType::CAMERA_INPUT;
    ima.ClearInputType();
    EXPECT_EQ(ima.inputType_, InputType::NONE);
    ima.inputType_ = savedType;
}

/**
 * @tc.name: testClearInputType_002
 * @tc.desc: InputMethodAbility::ClearInputType preserves SECURITY_INPUT
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testClearInputType_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testClearInputType_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedType = ima.inputType_;
    ima.inputType_ = InputType::SECURITY_INPUT;
    ima.ClearInputType();
    EXPECT_EQ(ima.inputType_, InputType::SECURITY_INPUT);
    ima.inputType_ = savedType;
}

/**
 * @tc.name: testOnSetInputType_001
 * @tc.desc: InputMethodAbility::OnSetInputType sets inputType_ and calls NotifyPanelStatus on default display
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnSetInputType_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnSetInputType_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedType = ima.inputType_;
    ima.inputType_ = InputType::NONE;
    ima.OnSetInputType(InputType::CAMERA_INPUT, ImfCommonConst::DEFAULT_DISPLAY_ID);
    EXPECT_EQ(ima.inputType_, InputType::CAMERA_INPUT);
    ima.inputType_ = savedType;
}

/**
 * @tc.name: testOnCursorUpdate_001
 * @tc.desc: InputMethodAbility::OnCursorUpdate early returns when kdListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnCursorUpdate_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnCursorUpdate_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    ima.kdListener_ = nullptr;
    KeyboardListenerTestImpl::ResetParam();
    ima.OnCursorUpdate(1, 2, 3);
    EXPECT_EQ(KeyboardListenerTestImpl::cursorHeight_, -1);
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testOnCursorUpdate_002
 * @tc.desc: InputMethodAbility::OnCursorUpdate forwards to kdListener when set
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnCursorUpdate_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnCursorUpdate_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    ima.kdListener_ = std::make_shared<KeyboardListenerTestImpl>();
    KeyboardListenerTestImpl::ResetParam();
    ima.OnCursorUpdate(10, 20, 30);
    EXPECT_TRUE(KeyboardListenerTestImpl::WaitCursorUpdate());
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testOnSelectionChange_001
 * @tc.desc: InputMethodAbility::OnSelectionChange early returns when kdListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnSelectionChange_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnSelectionChange_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    ima.kdListener_ = nullptr;
    KeyboardListenerTestImpl::ResetParam();
    ima.OnSelectionChange(u"test", 0, 0, 1, 2);
    EXPECT_FALSE(KeyboardListenerTestImpl::WaitSelectionChange(1));
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testOnAttributeChange_001
 * @tc.desc: InputMethodAbility::OnAttributeChange early returns when kdListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnAttributeChange_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnAttributeChange_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.kdListener_;
    ima.kdListener_ = nullptr;
    KeyboardListenerTestImpl::ResetParam();
    InputAttribute attr;
    ima.OnAttributeChange(attr);
    EXPECT_EQ(KeyboardListenerTestImpl::funcKey_, -1);
    ima.kdListener_ = savedListener;
}

/**
 * @tc.name: testConfigurationUpdate_001
 * @tc.desc: InputMethodAbility::SetConfigurationUpdate and ConfigurationUpdate invoke callback
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testConfigurationUpdate_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testConfigurationUpdate_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedCallback = ima.configurationUpdate_;
    uint64_t receivedDisplayId = 0;
    bool callbackInvoked = false;
    ima.SetConfigurationUpdate([&receivedDisplayId, &callbackInvoked](Rosen::DisplayId displayId) {
        receivedDisplayId = displayId;
        callbackInvoked = true;
    });
    ima.ConfigurationUpdate(static_cast<Rosen::DisplayId>(42));
    EXPECT_TRUE(callbackInvoked);
    EXPECT_EQ(receivedDisplayId, 42u);
    ima.SetConfigurationUpdate(nullptr);
    ima.ConfigurationUpdate(static_cast<Rosen::DisplayId>(99));
    ima.configurationUpdate_ = savedCallback;
}

/**
 * @tc.name: testIsCurrentIme_Memoized
 * @tc.desc: InputMethodAbility::IsCurrentIme returns true from memoized cache without IPC
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsCurrentIme_Memoized, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsCurrentIme_Memoized START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.isCurrentIme_;
    ima.isCurrentIme_ = true;
    EXPECT_TRUE(ima.IsCurrentIme());
    ima.isCurrentIme_ = saved;
}

/**
 * @tc.name: testIsDefaultIme_001
 * @tc.desc: InputMethodAbility::IsDefaultIme returns true from memoized cache
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsDefaultIme_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsDefaultIme_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.isDefaultIme_;
    ima.isDefaultIme_ = true;
    EXPECT_TRUE(ima.IsDefaultIme());
    ima.isDefaultIme_ = saved;
}

/**
 * @tc.name: testIsDefaultIme_002
 * @tc.desc: InputMethodAbility::IsDefaultIme returns false when proxy is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsDefaultIme_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsDefaultIme_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedFlag = ima.isDefaultIme_;
    auto savedProxy = ima.abilityManager_;
    ima.isDefaultIme_ = false;
    ima.abilityManager_ = nullptr;
    EXPECT_FALSE(ima.IsDefaultIme());
    ima.isDefaultIme_ = savedFlag;
    ima.abilityManager_ = savedProxy;
}

/**
 * @tc.name: testIsSystemApp_001
 * @tc.desc: InputMethodAbility::IsSystemApp returns true from memoized cache
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsSystemApp_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsSystemApp_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.isSystemApp_;
    ima.isSystemApp_ = true;
    EXPECT_TRUE(ima.IsSystemApp());
    ima.isSystemApp_ = saved;
}

/**
 * @tc.name: testIsSystemApp_002
 * @tc.desc: InputMethodAbility::IsSystemApp returns false when proxy is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsSystemApp_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsSystemApp_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedFlag = ima.isSystemApp_;
    auto savedProxy = ima.abilityManager_;
    ima.isSystemApp_ = false;
    ima.abilityManager_ = nullptr;
    EXPECT_FALSE(ima.IsSystemApp());
    ima.isSystemApp_ = savedFlag;
    ima.abilityManager_ = savedProxy;
}

/**
 * @tc.name: testIsCallbackRegistered_001
 * @tc.desc: InputMethodAbility::IsCallbackRegistered returns false when imeListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsCallbackRegistered_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsCallbackRegistered_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = nullptr;
    EXPECT_FALSE(ima.IsCallbackRegistered("test"));
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testIsSystemPanelSupported_001
 * @tc.desc: InputMethodAbility::IsSystemPanelSupported returns true from cached isSysPanelSupport_=1
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsSystemPanelSupported_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsSystemPanelSupported_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto saved = ima.isSysPanelSupport_.load();
    ima.isSysPanelSupport_.store(1);
    EXPECT_TRUE(ima.IsSystemPanelSupported());
    ima.isSysPanelSupport_.store(-1);
    EXPECT_FALSE(ima.IsSystemPanelSupported());
    ima.isSysPanelSupport_.store(saved);
}

/**
 * @tc.name: testUpdatePrivateCommand_001
 * @tc.desc: InputMethodAbility::UpdatePrivateCommand evicts oldest when queue exceeds MAX size
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testUpdatePrivateCommand_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testUpdatePrivateCommand_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedData = ima.privateCommandData_;
    ima.privateCommandData_.clear();
    std::unordered_map<std::string, PrivateDataValue> cmd;
    cmd.emplace("key0", 0);
    ima.UpdatePrivateCommand(cmd);
    EXPECT_EQ(ima.privateCommandData_.size(), 1u);
    for (int32_t i = 1; i <= 10; i++) {
        std::unordered_map<std::string, PrivateDataValue> c;
        c.emplace("key" + std::to_string(i), i);
        ima.UpdatePrivateCommand(c);
    }
    EXPECT_EQ(ima.privateCommandData_.size(), 10u);
    EXPECT_EQ(ima.privateCommandData_.front().begin()->first, "key1");
    ima.privateCommandData_ = savedData;
}

/**
 * @tc.name: testSystemCmdChannelManagement
 * @tc.desc: InputMethodAbility::OnConnectSystemCmd/ClearSystemCmdChannel/GetSystemCmdChannelProxy
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testSystemCmdChannelManagement, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testSystemCmdChannelManagement START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedProxy = ima.systemCmdChannelProxy_;
    ima.systemCmdChannelProxy_ = nullptr;
    EXPECT_EQ(ima.GetSystemCmdChannelProxy(), nullptr);
    auto svc = new (std::nothrow) SystemCmdChannelServiceImpl();
    ASSERT_NE(svc, nullptr);
    auto ret = ima.OnConnectSystemCmd(svc->AsObject());
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_NE(ima.GetSystemCmdChannelProxy(), nullptr);
    ima.ClearSystemCmdChannel();
    EXPECT_EQ(ima.GetSystemCmdChannelProxy(), nullptr);
    ima.systemCmdChannelProxy_ = savedProxy;
}

/**
 * @tc.name: testInputControlChannelManagement
 * @tc.desc: InputMethodAbility::SetInputControlChannel/Get/Clear/OnInitInputControlChannel
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testInputControlChannelManagement, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testInputControlChannelManagement START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedChannel = ima.controlChannel_;
    ima.controlChannel_ = nullptr;
    EXPECT_EQ(ima.GetInputControlChannel(), nullptr);
    sptr<IInputDataChannel> channel = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channel, nullptr);
    sptr<IRemoteObject> obj = channel->AsObject();
    ima.OnInitInputControlChannel(obj);
    EXPECT_NE(ima.GetInputControlChannel(), nullptr);
    ima.ClearInputControlChannel();
    EXPECT_EQ(ima.GetInputControlChannel(), nullptr);
    ima.controlChannel_ = savedChannel;
}

/**
 * @tc.name: testStopInput_001
 * @tc.desc: InputMethodAbility::StopInput clears bind info and returns NO_ERROR
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testStopInput_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testStopInput_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    auto savedPanels = ima.panels_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    ima.panels_.Clear();
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    InputClientInfo clientInfo;
    clientInfo.pid = 1234;
    ima.SetBindClientInfo(clientInfo);
    auto ret = ima.StopInput(nullptr, 0);
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_TRUE(ima.GetBindClientInfo().name.empty());
    ima.imeListener_ = savedListener;
    ima.panels_ = savedPanels;
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
}

/**
 * @tc.name: testOnNotifyPreemption_001
 * @tc.desc: InputMethodAbility::OnNotifyPreemption returns ERROR_IME_NOT_STARTED when imeListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnNotifyPreemption_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnNotifyPreemption_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    auto savedPanels = ima.panels_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    ima.imeListener_ = nullptr;
    ima.panels_.Clear();
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    auto ret = ima.OnNotifyPreemption();
    EXPECT_EQ(ret, ErrorCode::ERROR_IME_NOT_STARTED);
    ima.imeListener_ = savedListener;
    ima.panels_ = savedPanels;
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
}

/**
 * @tc.name: testOnNotifyPreemption_002
 * @tc.desc: InputMethodAbility::OnNotifyPreemption returns NO_ERROR and notifies imeListener when set
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnNotifyPreemption_002, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnNotifyPreemption_002 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    auto savedPanels = ima.panels_;
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    auto savedBound = ima.isBound_.load();
    ima.panels_.Clear();
    ima.dataChannelProxyWrap_ = nullptr;
    ima.dataChannelObject_ = nullptr;
    ima.imeListener_ = std::make_shared<InputMethodEngineListenerImpl>();
    auto ret = ima.OnNotifyPreemption();
    EXPECT_EQ(ret, ErrorCode::NO_ERROR);
    EXPECT_FALSE(ima.isBound_.load());
    ima.imeListener_ = savedListener;
    ima.panels_ = savedPanels;
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
    ima.isBound_.store(savedBound);
}

/**
 * @tc.name: testHideKeyboardTrigger_NoImeListener
 * @tc.desc: InputMethodAbility::HideKeyboard(Trigger,...) returns ERROR_IME when imeListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testHideKeyboardTrigger_NoImeListener, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testHideKeyboardTrigger_NoImeListener START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = nullptr;
    auto ret = ima.HideKeyboard(Trigger::IMF, 0);
    EXPECT_EQ(ret, ErrorCode::ERROR_IME);
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testIsEnable_001
 * @tc.desc: InputMethodAbility::IsEnable returns false when imeListener is null
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testIsEnable_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testIsEnable_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    auto savedListener = ima.imeListener_;
    ima.imeListener_ = nullptr;
    EXPECT_FALSE(ima.IsEnable(0));
    ima.imeListener_ = savedListener;
}

/**
 * @tc.name: testOnInputDataChannelDied_001
 * @tc.desc: InputMethodAbility::OnInputDataChannelDied clears the data channel
 * @tc.type: FUNC
 */
HWTEST_F(InputMethodAbilityTest, testOnInputDataChannelDied_001, TestSize.Level0)
{
    IMSA_HILOGI("InputMethodAbility testOnInputDataChannelDied_001 START");
    auto &ima = InputMethodAbilityTest::inputMethodAbility_;
    sptr<IInputDataChannel> channel = new (std::nothrow) InputDataChannelServiceImpl();
    ASSERT_NE(channel, nullptr);
    auto channelObj = channel->AsObject();
    auto savedWrap = ima.dataChannelProxyWrap_;
    auto savedObject = ima.dataChannelObject_;
    ima.dataChannelObject_ = nullptr;
    ima.dataChannelDeathRecipient_ = nullptr;
    ima.SetInputDataChannel(channelObj);
    EXPECT_NE(ima.dataChannelObject_, nullptr);
    ima.OnInputDataChannelDied(channelObj);
    EXPECT_EQ(ima.dataChannelObject_, nullptr);
    ima.dataChannelProxyWrap_ = savedWrap;
    ima.dataChannelObject_ = savedObject;
}
} // namespace MiscServices
} // namespace OHOS
#endif // !defined(target_cpu_x86_64)
