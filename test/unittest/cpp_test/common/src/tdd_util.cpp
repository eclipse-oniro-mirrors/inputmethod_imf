/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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
#include "full_ime_info_manager.h"
#include "settings_data_utils.h"
#include "user_session_manager.h"
#include "task_manager.h"

#include <unistd.h>

#include <csignal>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

#include "accesstoken_kit.h"
#include "ability_manager_client.h"
#include "datashare_helper.h"
#include "display_info.h"
#include "display_manager_lite.h"
#include "global.h"
#include "if_system_ability_manager.h"
#include "input_method_controller.h"
#include "iservice_registry.h"
#include "key_event_util.h"
#include "mock_token.h"
#include "nativetoken_kit.h"
#include "os_account_manager.h"
#include "scope_utils.h"
#include "system_ability.h"
#include "system_ability_definition.h"
#include "tdd_util.h"
#include "token_setproc.h"
#ifdef TDD_SCREENLOCK_MGR_ENABLE
#include "iremote_stub.h"
#include "message_parcel.h"
#include "screenlock_manager.h"
#endif
#ifdef TDD_USE_SCENEBOARD
#include "window_manager_lite.h"
#endif

namespace OHOS {
namespace MiscServices {
using namespace OHOS::Security::AccessToken;
using namespace OHOS::AccountSA;
using namespace OHOS::AAFwk;
using namespace Rosen;
constexpr int32_t INVALID_USER_ID = -1;
constexpr int32_t MAIN_USER_ID = 100;
constexpr const uint16_t EACH_LINE_LENGTH = 500;
static constexpr int32_t MAX_TIMEOUT_WAIT_FOCUS = 2000;
constexpr int32_t WAIT_CLICK_COMPLETE = 100;
constexpr int32_t KEY_CODE_BACK = 2;
constexpr int32_t ENSURE_FOREGROUND_RETRY_TIMES = 3;
constexpr int32_t FOREGROUND_CHECK_INTERVAL = 500 * 1000; // 500ms
constexpr int32_t WAIT_UNLOCK_COMPLETE = 1;               // 1s
uint64_t TddUtil::selfTokenID_ = 0;
int32_t TddUtil::userID_ = INVALID_USER_ID;
std::string TddUtil::currentBundleNameMock_;
sptr<Window> TddUtil::WindowManager::window_ = nullptr;
int32_t TddUtil::WindowManager::currentWindowId_ = 0;
uint64_t TddUtil::WindowManager::windowTokenId_ = 0;
std::shared_ptr<BlockData<bool>> FocusChangedListenerTestImpl::isFocused_ =
    std::make_shared<BlockData<bool>>(MAX_TIMEOUT_WAIT_FOCUS, false);
std::shared_ptr<BlockData<bool>> FocusChangedListenerTestImpl::unFocused_ =
    std::make_shared<BlockData<bool>>(MAX_TIMEOUT_WAIT_FOCUS, false);
static constexpr const char *ENABLE_IME = "settings.inputmethod.enable_ime";
void FocusChangedListenerTestImpl::OnFocused(const sptr<Rosen::FocusChangeInfo> &focusChangeInfo)
{
    IMSA_HILOGI("get onFocus information from window manager.");
    if (focusChangeInfo->windowId_ == TddUtil::WindowManager::currentWindowId_) {
        getFocus_ = true;
        isFocused_->SetValue(getFocus_);
        unFocused_->Clear(false);
    }
}

void FocusChangedListenerTestImpl::OnUnfocused(const sptr<Rosen::FocusChangeInfo> &focusChangeInfo)
{
    IMSA_HILOGI("get unfocus information from window manager.");
    if (focusChangeInfo->windowId_ == TddUtil::WindowManager::currentWindowId_) {
        getFocus_ = false;
        isFocused_->Clear(false);
        bool unFocus = !getFocus_;
        unFocused_->SetValue(unFocus);
    }
}

int32_t TddUtil::GetCurrentUserId()
{
    if (userID_ != INVALID_USER_ID) {
        return userID_;
    }
    int32_t userId = -1;
    auto ret = OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetForegroundOsAccountLocalId failed");
        return MAIN_USER_ID;
    }
    return userId;
}
void TddUtil::StorageSelfTokenID()
{
    selfTokenID_ = GetSelfTokenID();
    // 保存 shell 进程的 tokenId，供 MockToken 在 user 版本 mock 权限时使用
    MockToken::SetTestEnvironment(selfTokenID_);
}

uint64_t TddUtil::AllocTestTokenID(
    bool isSystemApp, const std::string &bundleName, const std::vector<std::string> &premission)
{
    IMSA_HILOGI("bundleName: %{public}s", bundleName.c_str());
    // 优先尝试 AllocHapToken（debug/root 版本可用），失败则通过 mock foundation 进程
    // 调用 InitHapToken（user 版本兼容方案）。参考 wiki WIKI202506197190466。
    HapInfoParams infoParams = { .userID = GetCurrentUserId(),
        .bundleName = bundleName,
        .instIndex = 0,
        .appIDDesc = bundleName,
        .isSystemApp = isSystemApp };
    std::vector<PermissionStateFull> permStateList;
    for (const auto &prem : premission) {
        PermissionStateFull permissionState = { .permissionName = prem,
            .isGeneral = true,
            .resDeviceID = { "local" },
            .grantStatus = { PermissionState::PERMISSION_GRANTED },
            .grantFlags = { 1 } };
        permStateList.push_back(permissionState);
    }
    HapPolicyParams policyParams = {
        .apl = APL_NORMAL, .domain = bundleName, .permList = {}, .permStateList = permStateList
    };
    if (premission.empty()) {
        policyParams = { .apl = APL_NORMAL, .domain = bundleName, .permList = {}, .permStateList = {} };
    }
    auto tokenInfo = AccessTokenKit::AllocHapToken(infoParams, policyParams);
    if (tokenInfo.tokenIDEx != 0) {
        return tokenInfo.tokenIDEx;
    }
    // User 版本 fallback：通过 mock foundation 进程调用 InitHapToken
    HapInfoParams wikiInfoParams = {
        .userID = GetCurrentUserId(),
        .bundleName = bundleName,
        .instIndex = 0,
        .appIDDesc = "AccessTokenTestAppID",
        .apiVersion = MockToken::DEFAULT_API_VERSION,
        .isSystemApp = isSystemApp,
        .appDistributionType = "",
    };
    HapPolicyParams wikiPolicyParams = {
        .apl = APL_NORMAL,
        .domain = "accesstoken_test_domain",
    };
    for (const auto &prem : premission) {
        PermissionDef permDefResult;
        if (AccessTokenKit::GetDefPermission(prem, permDefResult) != RET_SUCCESS) {
            continue;
        }
        PermissionStateFull permState = { .permissionName = prem,
            .isGeneral = true,
            .resDeviceID = { "local" },
            .grantStatus = { PermissionState::PERMISSION_GRANTED },
            .grantFlags = { 1 } };
        wikiPolicyParams.permStateList.emplace_back(permState);
        if (permDefResult.availableLevel > wikiPolicyParams.apl) {
            wikiPolicyParams.aclRequestedList.emplace_back(prem);
        }
    }
    AccessTokenIDEx tokenIdEx = { 0 };
    uint64_t selfTokenId = GetSelfTokenID();
    if (MockToken::GetNativeTokenIdFromProcess("foundation") == selfTokenId) {
        AccessTokenKit::InitHapToken(wikiInfoParams, wikiPolicyParams, tokenIdEx);
    } else {
        MockNativeToken mock("foundation");
        AccessTokenKit::InitHapToken(wikiInfoParams, wikiPolicyParams, tokenIdEx);
        SetSelfTokenID(selfTokenId);
    }
    return tokenIdEx.tokenIDEx;
}

uint64_t TddUtil::GetTestTokenID(const std::string &bundleName)
{
    HapInfoParams infoParams = { .userID = GetCurrentUserId(), .bundleName = bundleName,
        .instIndex = 0, .appIDDesc = "ohos.inputmethod_test.demo"
    };
    return AccessTokenKit::GetHapTokenID(infoParams.userID, infoParams.bundleName, infoParams.instIndex);
}

void TddUtil::DeleteTestTokenID(uint64_t tokenId)
{
    AccessTokenID accessTokenId = static_cast<AccessTokenID>(tokenId & 0xFFFFFFFF);
    int32_t ret = AccessTokenKit::DeleteToken(accessTokenId);
    if (ret != 0) {
        // Fallback: use wiki approach for user version
        MockToken::DeleteTestHapToken(tokenId);
    }
}

void TddUtil::SetTestTokenID(uint64_t tokenId)
{
    auto ret = SetSelfTokenID(tokenId);
    IMSA_HILOGI("SetSelfTokenID ret: %{public}d", ret);
}

void TddUtil::RestoreSelfTokenID()
{
    auto ret = SetSelfTokenID(selfTokenID_);
    IMSA_HILOGI("SetSelfTokenID ret = %{public}d", ret);
}

uint64_t TddUtil::GetCurrentTokenID()
{
    return GetSelfTokenID();
}

int32_t TddUtil::GetUid(const std::string &bundleName)
{
    auto bundleMgr = GetBundleMgr();
    if (bundleMgr == nullptr) {
        IMSA_HILOGE("bundleMgr nullptr");
        return -1;
    }
    auto uid = bundleMgr->GetUidByBundleName(bundleName, GetCurrentUserId());
    if (uid == -1) {
        IMSA_HILOGE("failed to get information and the parameters may be wrong.");
        return -1;
    }
    IMSA_HILOGI("bundleName: %{public}s, uid: %{public}d", bundleName.c_str(), uid);
    return uid;
}

void TddUtil::SetSelfUid(int32_t uid)
{
    setuid(uid);
    IMSA_HILOGI("set uid to: %{public}d", uid);
}

bool TddUtil::ExecuteCmd(const std::string &cmd, std::string &result)
{
    char buff[EACH_LINE_LENGTH] = { 0x00 };
    std::stringstream output;
    FILE *ptr = popen(cmd.c_str(), "r");
    if (ptr != nullptr) {
        IMSA_HILOGI("Execute cmd: %{public}s", cmd.c_str());
        while (fgets(buff, sizeof(buff), ptr) != nullptr) {
            output << buff;
        }
        pclose(ptr);
        ptr = nullptr;
    } else {
        return false;
    }
    result = output.str();
    return true;
}

pid_t TddUtil::GetImsaPid()
{
    auto currentToken = GetSelfTokenID();
    GrantNativePermission();
    auto saMgr = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    SystemProcessInfo info;
    int32_t ret = saMgr->GetSystemProcessInfo(INPUT_METHOD_SYSTEM_ABILITY_ID, info);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to get sa info, ret: %{public}d", ret);
        return -1;
    }
    SetSelfTokenID(currentToken);
    return info.pid;
}

bool TddUtil::KillImsaProcess()
{
    pid_t pid = GetImsaPid();
    if (pid == -1) {
        IMSA_HILOGE("failed to get pid");
        return false;
    }
    auto ret = kill(pid, SIGTERM);
    if (ret != 0) {
        IMSA_HILOGE("Kill failed, ret: %{public}d", ret);
        return false;
    }
    IMSA_HILOGI("Kill [%{public}d] success", pid);
    return true;
}

sptr<OHOS::AppExecFwk::IBundleMgr> TddUtil::GetBundleMgr()
{
    sptr<ISystemAbilityManager> systemAbilityManager =
        SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (systemAbilityManager == nullptr) {
        IMSA_HILOGE("systemAbilityManager is nullptr");
        return nullptr;
    }
    sptr<IRemoteObject> remoteObject = systemAbilityManager->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID);
    if (remoteObject == nullptr) {
        IMSA_HILOGE("remoteObject is nullptr");
        return nullptr;
    }
    return iface_cast<AppExecFwk::IBundleMgr>(remoteObject);
}

int TddUtil::GetUserIdByBundleName(const std::string &bundleName, const int currentUserId)
{
    auto bundleMgr = TddUtil::GetBundleMgr();
    if (bundleMgr == nullptr) {
        IMSA_HILOGE("Get bundleMgr failed.");
        return -1;
    }
    auto uid = bundleMgr->GetUidByBundleName(bundleName, currentUserId);
    if (uid == -1) {
        IMSA_HILOGE("failed to get information and the parameters may be wrong.");
        return -1;
    }
    // 200000 means userId = uid / 200000.
    return uid / 200000;
}

void TddUtil::GrantNativePermission()
{
    // 优先尝试通过 GetAccessTokenId 创建 system_core native token（debug/root 版本可用）。
    // 如果失败（user 版本不生效），则通过 mock 已有 SA 进程的 tokenId 获取系统权限。
    // 参考 wiki WIKI202506197190466。
    const char *perms[] = {
        "ohos.permission.MANAGE_SECURE_SETTINGS",
        "ohos.permission.CONNECT_IME_ABILITY",
        "ohos.permission.MANAGE_SETTINGS",
        "ohos.permission.INJECT_INPUT_EVENT",
        "ohos.permission.GET_BUNDLE_INFO_PRIVILEGED",
        "ohos.permission.GET_RUNNING_INFO",
        "ohos.permission.MANAGE_LOCAL_ACCOUNTS",
    };
    TokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = sizeof(perms) / sizeof(perms[0]),
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = nullptr,
        .processName = "imf_test",
        .aplStr = "system_core",
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    if (tokenId != 0) {
        int res = SetSelfTokenID(tokenId);
        if (res == 0) {
            AccessTokenKit::ReloadNativeTokenInfo();
            IMSA_HILOGI("GrantNativePermission via GetAccessTokenId success, tokenId: %{public}" PRIu64, tokenId);
            return;
        }
        IMSA_HILOGE("SetSelfTokenID fail via GetAccessTokenId, res: %{public}d, fallback to wiki", res);
    }
    // User 版本 fallback：mock 已有 SA 进程的 tokenId
    tokenId = MockToken::GetNativeTokenIdFromProcess("inputmethod_service");
    if (tokenId == 0) {
        IMSA_HILOGE("failed to get inputmethod_service tokenId, fallback to foundation");
        tokenId = MockToken::GetNativeTokenIdFromProcess("foundation");
    }
    int res = SetSelfTokenID(tokenId);
    if (res == 0) {
        IMSA_HILOGI("GrantNativePermission via wiki fallback success, tokenId: %{public}" PRIu64, tokenId);
    } else {
        IMSA_HILOGE("SetSelfTokenID fail, res: %{public}d", res);
    }
}

void TddUtil::PushEnableImeValue(const std::string &key, const std::string &value)
{
    IMSA_HILOGI("key: %{public}s, value: %{public}s", key.c_str(), value.c_str());
    auto helper = SettingsDataUtils::GetInstance().CreateDataShareHelper(SETTING_URI_PROXY);
    if (helper == nullptr) {
        IMSA_HILOGE("helper is nullptr.");
        return;
    }
    DataShare::DataShareValueObject keyObj(key);
    DataShare::DataShareValueObject valueObj(value);
    DataShare::DataShareValuesBucket bucket;
    bucket.Put(SETTING_COLUMN_KEYWORD, keyObj);
    bucket.Put(SETTING_COLUMN_VALUE, valueObj);
    DataShare::DataSharePredicates predicates;
    predicates.EqualTo(SETTING_COLUMN_KEYWORD, key);
    Uri uri(SettingsDataUtils::GetInstance().GenerateTargetUri(SETTING_URI_PROXY, key));
    if (helper->Update(uri, predicates, bucket) <= 0) {
        int index = helper->Insert(uri, bucket);
        IMSA_HILOGI("no data exists, insert ret index: %{public}d", index);
    } else {
        IMSA_HILOGI("data exits");
    }
    bool ret = SettingsDataUtils::GetInstance().ReleaseDataShareHelper(helper);
    IMSA_HILOGI("ReleaseDataShareHelper isSuccess: %{public}d", ret);
}

void TddUtil::DeleteGlobalTable(const std::string &key)
{
    IMSA_HILOGI("key: %{public}s", key.c_str());
    std::string uriProxy = SETTING_URI_PROXY;
    DeleteTable(key, uriProxy);
}

void TddUtil::DeleteUserTable(int32_t userId, const std::string &key)
{
    IMSA_HILOGI("userId:%{public}d, key:%{public}s", userId, key.c_str());
    std::string uriProxy = SETTINGS_USER_DATA_URI + std::to_string(userId) + "?Proxy=true";
    DeleteTable(key, uriProxy);
}

void TddUtil::DeleteTable(const std::string &key, const std::string &uriProxy)
{
    auto helper = SettingsDataUtils::GetInstance().CreateDataShareHelper(uriProxy);
    if (helper == nullptr) {
        IMSA_HILOGE("helper is nullptr.");
        return;
    }
    DataShare::DataSharePredicates predicates;
    predicates.EqualTo(SETTING_COLUMN_KEYWORD, key);
    Uri uri(SettingsDataUtils::GetInstance().GenerateTargetUri(uriProxy, key));
    auto result = helper->DeleteEx(uri, predicates);
    IMSA_HILOGI("Delete ret: [%{public}d, %{public}d]", result.first, result.second);
    bool ret = SettingsDataUtils::GetInstance().ReleaseDataShareHelper(helper);
    IMSA_HILOGI("ReleaseDataShareHelper isSuccess: %{public}d", ret);
}

void TddUtil::SetGlobalTable(const std::string &key, const std::string &content)
{
    std::string uriProxy = SETTING_URI_PROXY;
    SetTable(key, uriProxy, content);
}
void TddUtil::SetUserTable(int32_t userId, const std::string &key, const std::string &content)
{
    std::string uriProxy = SETTINGS_USER_DATA_URI + std::to_string(userId) + "?Proxy=true";
    SetTable(key, uriProxy, content);
}

void TddUtil::SetTable(const std::string &key, const std::string &uriProxy, const std::string &content)
{
    SettingsDataUtils::GetInstance().SetStringValue(uriProxy, key, content);
}

std::string TddUtil::GetTable(const std::string &key, const std::string &uriProxy)
{
    std::string content;
    auto ret = SettingsDataUtils::GetInstance().GetStringValue(uriProxy, key, content);
    IMSA_HILOGI("%{public}s/%{public}s ret:%{public}d.", key.c_str(), uriProxy.c_str(), ret);
    return content;
}

std::string TddUtil::GetGlobalTable(const std::string &key)
{
    std::string uriProxy = SETTING_URI_PROXY;
    return GetTable(key, uriProxy);
}

std::string TddUtil::GetUserTable(int32_t userId, const std::string &key)
{
    std::string uriProxy = SETTINGS_USER_DATA_URI + std::to_string(userId) + "?Proxy=true";
    return GetTable(key, uriProxy);
}

int32_t TddUtil::GetEnableData(std::string &value)
{
    auto ret = SettingsDataUtils::GetInstance().GetStringValue(SETTING_URI_PROXY, ENABLE_IME, value);
    if (ret == ErrorCode::NO_ERROR) {
        IMSA_HILOGI("success, value: %{public}s", value.c_str());
    }
    IMSA_HILOGI("GetStringValue ret: %{public}d", ret);
    return ret;
}

void TddUtil::InitWindow(bool isShow)
{
    WindowManager::RegisterFocusChangeListener();
    WindowManager::CreateWindow();
    if (!isShow) {
        return;
    }
    WindowManager::ShowWindow();
    bool isFocused = FocusChangedListenerTestImpl::isFocused_->GetValue();
    IMSA_HILOGI("getFocus end, isFocused = %{public}d", isFocused);
}

void TddUtil::DestroyWindow()
{
    WindowManager::HideWindow();
    WindowManager::DestroyWindow();
}

bool TddUtil::GetFocused()
{
    WindowManager::ShowWindow();
    bool isFocused = FocusChangedListenerTestImpl::isFocused_->GetValue();
    IMSA_HILOGI("getFocus end, isFocused = %{public}d", isFocused);
    return isFocused;
}

bool TddUtil::GetUnfocused()
{
    WindowManager::HideWindow();
    bool unFocused = FocusChangedListenerTestImpl::unFocused_->GetValue();
    IMSA_HILOGI("unFocused end, unFocused = %{public}d", unFocused);
    return unFocused;
}

void TddUtil::InitCurrentImePermissionInfo()
{
    auto userId = GetCurrentUserId();
    auto session = UserSessionManager::GetInstance().GetUserSession(userId);
    if (session == nullptr) {
        UserSessionManager::GetInstance().AddUserSession(userId);
    }
    session = UserSessionManager::GetInstance().GetUserSession(userId);
    if (session == nullptr) {
        IMSA_HILOGE("session is nullptr.");
        return;
    }
    std::shared_ptr<Property> property = nullptr;
    InputMethodController::GetInstance()->GetDefaultInputMethod(property);
    if (property == nullptr) {
        IMSA_HILOGI("default ime is nullptr.");
        return;
    }
    currentBundleNameMock_ = property->name;
    sptr<AAFwk::IAbilityConnection> connection = nullptr;
    bool isFirstStart = false;
    session->InitRealImeData(connection, isFirstStart, { property->name, property->id });
}

void TddUtil::EnabledAllIme()
{
    auto imc = InputMethodController::GetInstance();
    if (imc == nullptr) {
        return;
    }
    std::vector<Property> props;
    imc->ListInputMethod(false, props);
    for (const auto &prop : props) {
        imc->EnableIme(prop.name, prop.id, EnabledStatus::BASIC_MODE);
    }
}

void TddUtil::DisabledAllIme()
{
    auto imc = InputMethodController::GetInstance();
    if (imc == nullptr) {
        return;
    }
    std::vector<Property> props;
    imc->ListInputMethod(true, props);
    for (const auto &prop : props) {
        imc->EnableIme(prop.name, prop.id, EnabledStatus::DISABLED);
    }
}

void TddUtil::StartApp(const std::string &bundleName)
{
    std::string cmd = std::string("aa start ability -a EntryAbility -b") + " " + bundleName;
    std::string result;
    auto ret = ExecuteCmd(cmd, result);
    IMSA_HILOGI("ExecuteCmd ret = %{public}d", ret);
    sleep(WAIT_APP_START_COMPLETE);
}

void TddUtil::StopApp(const std::string &bundleName)
{
    static std::string cmd = std::string("aa force-stop") + " " + bundleName;
    std::string result;
    auto ret = ExecuteCmd(cmd, result);
    IMSA_HILOGI("ExecuteCmd ret = %{public}d", ret);
}

namespace {
#ifdef TDD_USE_SCENEBOARD
std::string GetTopBundleName();

bool IsFocusedByApp(const std::string &bundleName)
{
    // Compare the uid of the focus window owner with the uid of the target app, so that any popup
    // (permission dialog, notification dialog, sub-window dialog, etc.) holding the focus is detected.
    Rosen::FocusChangeInfo focusInfo;
    {
        // SceneSessionManager::GetFocusWindowInfo requires a native (SA) calling token, mock one
        // for the sync query, otherwise it is rejected and focusInfo keeps invalid default values.
        MockNativeToken mock("foundation");
        Rosen::WindowManagerLite::GetInstance(TddUtil::GetCurrentUserId()).GetFocusWindowInfo(focusInfo);
    }
    auto uid = TddUtil::GetUid(bundleName);
    if (focusInfo.uid_ > 0 && uid > 0) {
        IMSA_HILOGI("focus window uid: %{public}d, windowType: %{public}d, expect uid: %{public}d", focusInfo.uid_,
            static_cast<int32_t>(focusInfo.windowType_), uid);
        return focusInfo.uid_ == uid;
    }
    // Focus query unavailable (e.g. permission denied) or uid lookup failed: fall back to the weaker
    // top-ability check instead of wrongly reporting "not in foreground" while the app is actually on top.
    auto topBundle = GetTopBundleName();
    IMSA_HILOGW("focus window uid: %{public}d, app uid: %{public}d, invalid, fall back to top ability: %{public}s",
        focusInfo.uid_, uid, topBundle.c_str());
    return topBundle == bundleName;
}
#else
bool IsFocusedByApp(const std::string &bundleName)
{
    return AAFwk::AbilityManagerClient::GetInstance()->GetTopAbility().GetBundleName() == bundleName;
}
#endif

std::string GetTopBundleName()
{
    return AAFwk::AbilityManagerClient::GetInstance()->GetTopAbility().GetBundleName();
}
} // namespace

#ifdef TDD_SCREENLOCK_MGR_ENABLE
namespace {
constexpr uint32_t UNLOCK_CALLBACK_TIMEOUT_MS = 5000;

// Callback for ScreenLockManager::Unlock, mirroring UnlockScreenCallback in
// distributed_notification_service (distributed_operation_helper.cpp).
class TddUnlockScreenCallback : public IRemoteStub<ScreenLock::ScreenLockCallbackInterface> {
public:
    TddUnlockScreenCallback() = default;
    ~TddUnlockScreenCallback() override = default;

    void OnCallBack(int32_t screenLockResult) override
    {
        IMSA_HILOGI("unlock screen callback result: %{public}d", screenLockResult);
        result_.SetValue(screenLockResult);
    }

    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        if (data.ReadInterfaceToken() != GetDescriptor()) {
            IMSA_HILOGE("remote descriptor is not the same as local descriptor.");
            return ScreenLock::E_SCREENLOCK_TRANSACT_ERROR;
        }
        if (code != ScreenLock::ScreenLockCallbackInterface::ON_CALLBACK) {
            return OHOS::UNKNOWN_TRANSACTION;
        }
        int32_t screenLockResult = 0;
        if (!data.ReadInt32(screenLockResult)) {
            return ScreenLock::E_SCREENLOCK_READ_PARCEL_ERROR;
        }
        OnCallBack(screenLockResult);
        return OHOS::NO_ERROR;
    }

    BlockData<int32_t> result_{ UNLOCK_CALLBACK_TIMEOUT_MS, 0 };
};
} // namespace
#endif

void TddUtil::WakeUpAndUnlockScreen()
{
    std::string result;
    // Wake the display up and switch to performance mode, so the suite will not be
    // interrupted by screen-off/lock during the run.
    auto ret = ExecuteCmd("power-shell wakeup", result);
    IMSA_HILOGI("power-shell wakeup ret = %{public}d", ret);
    ret = ExecuteCmd("power-shell setmode 602", result);
    IMSA_HILOGI("power-shell setmode performance-mode ret = %{public}d", ret);
#ifdef TDD_SCREENLOCK_MGR_ENABLE
    auto screenLockMgr = ScreenLock::ScreenLockManager::GetInstance();
    if (screenLockMgr != nullptr) {
        bool isLocked = false;
        auto code = screenLockMgr->IsLocked(isLocked);
        IMSA_HILOGI("IsLocked ret: %{public}d, isLocked: %{public}d", code, static_cast<int32_t>(isLocked));
        if (code == ScreenLock::E_SCREENLOCK_OK && !isLocked) {
            return;
        }
        // Programmatic unlock, no gesture needed.
        sptr<TddUnlockScreenCallback> listener = new (std::nothrow) TddUnlockScreenCallback();
        auto unlockRet = screenLockMgr->Unlock(ScreenLock::Action::UNLOCKSCREEN, listener);
        IMSA_HILOGI("Unlock ret: %{public}d", unlockRet);
        int32_t unlockResult = 0;
        listener->result_.GetValue(unlockResult);
        code = screenLockMgr->IsLocked(isLocked);
        IMSA_HILOGI("after unlock, result: %{public}d, IsLocked ret: %{public}d, isLocked: %{public}d", unlockResult,
            code, static_cast<int32_t>(isLocked));
        if (code == ScreenLock::E_SCREENLOCK_OK && !isLocked) {
            return;
        }
    }
#endif
    // Fallback: swipe up to dismiss the lock screen when Unlock is unavailable or failed.
    ret = ExecuteCmd("uinput -T -m 300 720 300 360 200", result);
    IMSA_HILOGI("unlock swipe ret = %{public}d", ret);
    sleep(WAIT_UNLOCK_COMPLETE);
}

bool TddUtil::EnsureAppForeground(const std::string &bundleName)
{
    for (int32_t i = 0; i < ENSURE_FOREGROUND_RETRY_TIMES; ++i) {
        if (IsFocusedByApp(bundleName)) {
            IMSA_HILOGI("%{public}s is in foreground.", bundleName.c_str());
            return true;
        }
        IMSA_HILOGW("%{public}s is not focused, top ability: %{public}s, dismiss popup and retry.",
            bundleName.c_str(), GetTopBundleName().c_str());
        // Dismiss the popup occupying the foreground (harmless if the foreground is home/a starting app).
        KeyEventUtil::SimulateKeyEvent(KEY_CODE_BACK);
        usleep(FOREGROUND_CHECK_INTERVAL);
        if (IsFocusedByApp(bundleName)) {
            IMSA_HILOGI("%{public}s is in foreground after dismissing popup.", bundleName.c_str());
            return true;
        }
        // Still not in foreground: (re)start to pull the app back to the foreground.
        StartApp(bundleName);
    }
    // The last StartApp result was not verified inside the loop, re-check before giving up.
    if (IsFocusedByApp(bundleName)) {
        IMSA_HILOGI("%{public}s is in foreground after restart.", bundleName.c_str());
        return true;
    }
    IMSA_HILOGE("%{public}s is still not in foreground, top ability: %{public}s", bundleName.c_str(),
        GetTopBundleName().c_str());
    return false;
}

void TddUtil::ClickApp()
{
    auto displayInfo = Rosen::DisplayManagerLite::GetInstance().GetDefaultDisplay();
    if (displayInfo == nullptr) {
        return;
    }
    int32_t Height = displayInfo->GetHeight() / 2;
    int32_t Width = displayInfo->GetWidth() / 2;
    std::string cmd = "uinput";
    cmd.append(" ")
        .append("-T")
        .append(" ")
        .append("-d")
        .append(" ")
        .append(std::to_string(Width))
        .append(" ")
        .append(std::to_string(Height))
        .append(" ")
        .append("-u")
        .append(" ")
        .append(std::to_string(Width))
        .append(" ")
        .append(std::to_string(Height));
    std::string result;
    auto ret = TddUtil::ExecuteCmd(cmd, result);
    IMSA_HILOGI("ExecuteCmd ret = %{public}d", ret);
    usleep(WAIT_CLICK_COMPLETE); // ensure click complete
}

namespace {
struct SwipePoint {
    int32_t x;
    int32_t yStart;
    int32_t yEnd;
};

bool BuildSwipeCmd(const SwipePoint &point, std::string &cmd)
{
    cmd = "uinput -T -m ";
    cmd.append(std::to_string(point.x))
        .append(" ")
        .append(std::to_string(point.yStart))
        .append(" ")
        .append(std::to_string(point.x))
        .append(" ")
        .append(std::to_string(point.yEnd))
        .append(" 300");
    return true;
}
}

bool TddUtil::SwipeUp()
{
    constexpr int32_t QUERY_DISPLAY_TIMES = 3;
    constexpr int32_t SWIPE_TIMES = 3;
    constexpr int32_t MIN_SCREEN_SIZE = 2;
    int32_t width = 0;
    int32_t height = 0;
    for (int32_t i = 0; i < QUERY_DISPLAY_TIMES; i++) {
        auto displayInfo = Rosen::DisplayManagerLite::GetInstance().GetDefaultDisplay();
        if (displayInfo != nullptr) {
            width = displayInfo->GetWidth();
            height = displayInfo->GetHeight();
            if (width >= MIN_SCREEN_SIZE && height >= MIN_SCREEN_SIZE) {
                break;
            }
        }
        usleep(WAIT_CLICK_COMPLETE);
    }
    std::vector<SwipePoint> points;
    if (width >= MIN_SCREEN_SIZE && height >= MIN_SCREEN_SIZE) {
        SwipePoint point{ width / 2, height * 4 / 5, height / 8 };
        points.push_back(point);
    } else {
        SwipePoint large{ 540, 1440, 180 };
        SwipePoint medium{ 360, 960, 120 };
        SwipePoint small{ 400, 600, 100 };
        SwipePoint minimal{ 200, 300, 60 };
        points.push_back(large);
        points.push_back(medium);
        points.push_back(small);
        points.push_back(minimal);
    }
    bool ret = false;
    for (const auto &point : points) {
        std::string cmd;
        BuildSwipeCmd(point, cmd);
        for (int32_t i = 0; i < SWIPE_TIMES; i++) {
            std::string result;
            auto execRet = TddUtil::ExecuteCmd(cmd, result);
            ret = ret || execRet;
            usleep(WAIT_CLICK_COMPLETE);
        }
    }
    IMSA_HILOGI("SwipeUp ret = %{public}d", ret);
    return ret;
}

bool TddUtil::WaitTaskEmpty()
{
    return BlockRetry(WAIT_TASK_EMPTY_INTERVAL, WAIT_TASK_EMPTY_TIMES, []() {
        return TaskManager::GetInstance().curTask_ == nullptr && TaskManager::GetInstance().amsTasks_.empty() &&
            TaskManager::GetInstance().imaTasks_.empty() && TaskManager::GetInstance().imsaTasks_.empty() &&
                TaskManager::GetInstance().innerTasks_.empty();
    });
}

void TddUtil::WindowManager::CreateWindow()
{
    if (windowTokenId_ == 0) {
        windowTokenId_ = AllocTestTokenID(true, "TestWindow", { "ohos.permission.SYSTEM_FLOAT_WINDOW" });
    }
    TokenScope scope(windowTokenId_);
    std::string windowName = "inputmethod_test_window";
    sptr<WindowOption> winOption = new OHOS::Rosen::WindowOption();
    winOption->SetWindowType(WindowType::WINDOW_TYPE_FLOAT);
    winOption->SetFocusable(true);
    std::shared_ptr<AbilityRuntime::Context> context = nullptr;
    WMError wmError = WMError::WM_OK;
    window_ = Window::Create(windowName, winOption, context, wmError);
    if (window_ == nullptr) {
        IMSA_HILOGE("failed to create window, ret: %{public}d", wmError);
        return;
    }
    IMSA_HILOGI("Create window ret:%{public}d", wmError);
    currentWindowId_ = window_->GetWindowId();
}

void TddUtil::WindowManager::ShowWindow()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is not exist.");
        return;
    }
    TokenScope scope(windowTokenId_);
    auto ret = window_->Show();
    IMSA_HILOGI("Show window end, ret = %{public}d", ret);
}

void TddUtil::WindowManager::HideWindow()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is not exist.");
        return;
    }
    TokenScope scope(windowTokenId_);
    auto ret = window_->Hide();
    IMSA_HILOGI("Hide window end, ret = %{public}d", ret);
}

void TddUtil::WindowManager::DestroyWindow()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ nullptr");
        return;
    }
    TokenScope scope(windowTokenId_);
    auto wmError = window_->Destroy();
    IMSA_HILOGI("Destroy window ret: %{public}d", wmError);
}

void TddUtil::WindowManager::RegisterFocusChangeListener()
{
    auto listener = new (std::nothrow) FocusChangedListenerTestImpl();
    WMError ret = Rosen::WindowManager::GetInstance().RegisterFocusChangedListener(listener);
    IMSA_HILOGI("register focus changed listener ret: %{public}d", ret);
}
} // namespace MiscServices
} // namespace OHOS
