/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include "input_method_setting_impl.h"

#include "ani_common.h"
#include "ime_event_monitor_manager_impl.h"
#include "ime_system_channel.h"
#include "input_method_controller.h"
#include "input_method_event_listener.h"
#include "js_utils.h"
#include "stdexcept"
#include "taihe/runtime.hpp"

namespace OHOS {
namespace MiscServices {
using namespace taihe;

InputMethodSettingImpl &InputMethodSettingImpl::GetInstance()
{
    static InputMethodSettingImpl instance;
    return instance;
}

array<InputMethodProperty_t> InputMethodSettingImpl::GetInputMethodsAsync(bool enable)
{
    std::vector<Property> properties;
    int32_t errCode = InputMethodController::GetInstance()->ListInputMethod(enable, properties);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), "failed to get input method!");
        IMSA_HILOGE("failed to get input method, errCode:%{public}d!", errCode);
        return array<InputMethodProperty_t>(nullptr, 0);
    }
    std::vector<InputMethodProperty_t> vecProperty;
    for (const auto &property : properties) {
        vecProperty.push_back(PropertyConverter::ConvertProperty(property));
    }
    return array<InputMethodProperty_t>(vecProperty);
}

array<InputMethodProperty_t> InputMethodSettingImpl::GetInputMethodsSyncByUserId(
    bool enable, optional_view<int32_t> userId)
{
    int32_t nativeUserId = -1;
    if (userId.has_value()) {
        nativeUserId = userId.value();
        if (nativeUserId < 0) {
            int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
            set_business_error(JsUtils::Convert(errCode), "userId must greater than 0");
            return array<InputMethodProperty_t>(nullptr, 0);
        }
    }
    std::vector<Property> properties;
    int32_t errCode = InputMethodController::GetInstance()->ListInputMethod(enable, properties, nativeUserId);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), "failed to get input method!");
        IMSA_HILOGE("failed to get input method, errCode:%{public}d!", errCode);
        return array<InputMethodProperty_t>(nullptr, 0);
    }
    std::vector<InputMethodProperty_t> vecProperty;
    for (const auto &property : properties) {
        vecProperty.push_back(PropertyConverter::ConvertProperty(property));
    }
    return array<InputMethodProperty_t>(vecProperty);
}

array<InputMethodSubtype_t> InputMethodSettingImpl::ListCurrentInputMethodSubtypeSync()
{
    std::vector<SubProperty> subProperties;
    int32_t errCode = InputMethodController::GetInstance()->ListCurrentInputMethodSubtype(subProperties);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        IMSA_HILOGE("failed to get input method subtype, errCode:%{public}d!", errCode);
        return array<InputMethodSubtype_t>(nullptr, 0);
    }
    std::vector<InputMethodSubtype_t> vecSubtype;
    for (const auto &property : subProperties) {
        vecSubtype.push_back(PropertyConverter::ConvertSubProperty(property));
    }
    return array<InputMethodSubtype_t>(vecSubtype);
}

array<InputMethodSubtype_t> InputMethodSettingImpl::ListInputMethodSubtypeSync(
    InputMethodProperty_t const &inputMethodProperty)
{
    Property property;
    property.name = std::string(inputMethodProperty.name);
    property.id = std::string(inputMethodProperty.id);
    if (property.name.empty() || property.id.empty()) {
        set_business_error(IMFErrorCode::EXCEPTION_PARAMCHECK, "name and id must be string and cannot empty");
        IMSA_HILOGE("Property name and id must be string and cannot empty");
        return array<InputMethodSubtype_t>(nullptr, 0);
    }
    std::vector<SubProperty> subProperties;
    int32_t errCode = InputMethodController::GetInstance()->ListInputMethodSubtype(property, subProperties);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        IMSA_HILOGE("failed to get input method subtype, errCode:%{public}d!", errCode);
        return array<InputMethodSubtype_t>(nullptr, 0);
    }
    std::vector<InputMethodSubtype_t> vecSubtype;
    for (const auto &property : subProperties) {
        vecSubtype.push_back(PropertyConverter::ConvertSubProperty(property));
    }
    return array<InputMethodSubtype_t>(vecSubtype);
}

array<InputMethodSubtype_t> InputMethodSettingImpl::GetInputMethodSubtypes(
    ::taihe::string_view bundleName, optional_view<int32_t> userId)
{
    int32_t nativeUserId = -1;
    if (userId.has_value()) {
        nativeUserId = userId.value();
        if (nativeUserId < 0) {
            int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
            set_business_error(JsUtils::Convert(errCode), "userId must greater than 0");
            return array<InputMethodSubtype_t>(nullptr, 0);
        }
    }
    Property property;
    property.name = std::string(bundleName);
    if (property.name.empty()) {
        set_business_error(IMFErrorCode::EXCEPTION_PARAMCHECK, "name must be string and cannot empty");
        IMSA_HILOGE("Property name and id must be string and cannot empty");
        return array<InputMethodSubtype_t>(nullptr, 0);
    }
    std::vector<SubProperty> subProperties;
    int32_t errCode =
        InputMethodController::GetInstance()->ListInputMethodSubtype(property, subProperties, nativeUserId);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        IMSA_HILOGE("failed to get input method subtype, errCode:%{public}d!", errCode);
        return array<InputMethodSubtype_t>(nullptr, 0);
    }
    std::vector<InputMethodSubtype_t> vecSubtype;
    for (const auto &property : subProperties) {
        vecSubtype.push_back(PropertyConverter::ConvertSubProperty(property));
    }
    return array<InputMethodSubtype_t>(vecSubtype);
}

bool InputMethodSettingImpl::IsPanelShown(PanelInfo_t const &panelInfo)
{
    PanelInfo info;
    if (panelInfo.flag.has_value()) {
        info.panelFlag = static_cast<PanelFlag>(panelInfo.flag.value().get_value());
    }
    info.panelType = static_cast<PanelType>(panelInfo.type.get_value());
    bool isShown = false;
    int32_t errorCode = InputMethodController::GetInstance()->IsPanelShown(info, isShown);
    if (errorCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errorCode), "failed to query is panel shown!");
        IMSA_HILOGE("failed to query is panel shown, errCode:%{public}d!", errorCode);
        return false;
    }
    return isShown;
}

bool InputMethodSettingImpl::IsPanelShownId(PanelInfo_t const &panelInfo, int64_t displayId)
{
    PanelInfo info;
    if (panelInfo.flag.has_value()) {
        info.panelFlag = static_cast<PanelFlag>(panelInfo.flag.value().get_value());
    }
    info.panelType = static_cast<PanelType>(panelInfo.type.get_value());
    uint64_t id = 0;
    if (displayId >= 0) {
        id = static_cast<uint64_t>(displayId);
    }
    bool isShown = false;
    IMSA_HILOGD("target displayId: %{public}" PRIu64 "", id);
    int32_t errorCode = InputMethodController::GetInstance()->IsPanelShown(id, info, isShown);
    if (errorCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errorCode), "failed to query is panel shown!");
        IMSA_HILOGE("failed to query is panel shown, errCode:%{public}d!", errorCode);
        return false;
    }
    return isShown;
}

array<InputMethodProperty_t> InputMethodSettingImpl::GetAllInputMethodsAsync()
{
    std::vector<Property> properties;
    int32_t errCode = InputMethodController::GetInstance()->ListInputMethod(properties);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), "failed to get input method!");
        IMSA_HILOGE("failed to get input method, errCode:%{public}d!", errCode);
        return array<InputMethodProperty_t>(nullptr, 0);
    }
    std::vector<InputMethodProperty_t> vecProperty;
    for (const auto &property : properties) {
        vecProperty.push_back(PropertyConverter::ConvertProperty(property));
    }
    return array<InputMethodProperty_t>(vecProperty);
}

array<InputMethodProperty_t> InputMethodSettingImpl::GetAllInputMethodsSyncByUserId(optional_view<int32_t> userId)
{
    int32_t nativeUserId = -1;
    if (userId.has_value()) {
        nativeUserId = userId.value();
        if (nativeUserId < 0) {
            int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
            set_business_error(JsUtils::Convert(errCode), "userId must greater than 0");
            return array<InputMethodProperty_t>(nullptr, 0);
        }
    }
    std::vector<Property> properties;
    int32_t errCode = InputMethodController::GetInstance()->ListInputMethod(properties, nativeUserId);
    if (errCode != ErrorCode::NO_ERROR) {
        set_business_error(JsUtils::Convert(errCode), "failed to get input method!");
        IMSA_HILOGE("failed to get input method, errCode:%{public}d!", errCode);
        return array<InputMethodProperty_t>(nullptr, 0);
    }
    std::vector<InputMethodProperty_t> vecProperty;
    for (const auto &property : properties) {
        vecProperty.push_back(PropertyConverter::ConvertProperty(property));
    }
    return array<InputMethodProperty_t>(vecProperty);
}

void InputMethodSettingImpl::RegisterImeEvent(std::string const &eventName, int32_t eventMask, callbackType &&f,
    uintptr_t opq)
{
    auto ret = ImeEventMonitorManagerImpl::GetInstance().RegisterImeEventListener(eventMask,
        InputMethodEventListener::GetInstance());
    if (ret == ErrorCode::NO_ERROR) {
        RegisterListener(eventName, std::forward<callbackType>(f), opq);
    } else {
        HandleRegistrationError(eventName, ret);
    }
}

void InputMethodSettingImpl::UnregisterImeEvent(std::string const &eventName, int32_t eventMask,
    optional_view<uintptr_t> opq)
{
    bool isUpdateFlag = false;
    UnregisterListener(eventName, opq, isUpdateFlag);

    if (isUpdateFlag) {
        auto ret = ImeEventMonitorManagerImpl::GetInstance().UnRegisterImeEventListener(eventMask,
            InputMethodEventListener::GetInstance());
        IMSA_HILOGI("Updated event: %{public}s flag, ret: %{public}d", eventName.c_str(), ret);
        if (ret != ErrorCode::NO_ERROR) {
            set_business_error(JsUtils::Convert(ret), "failed to unregister input method event!");
        }
    }
}
void InputMethodSettingImpl::HandleRegistrationError(std::string const &eventName, int32_t errorCode)
{
    auto errCode = JsUtils::Convert(errorCode);
    set_business_error(errCode, JsUtils::ToMessage(errCode));
    IMSA_HILOGE("Failed to register %{public}s, error: %{public}d", eventName.c_str(), errorCode);
}
void InputMethodSettingImpl::RegisterListener(std::string const &type, callbackType &&cb, uintptr_t opq)
{
    std::lock_guard<std::mutex> lock(mutex_);
    ani_object callbackObj = reinterpret_cast<ani_object>(opq);
    ani_ref callbackRef;
    ani_env *env = taihe::get_env();
    if (env == nullptr || ANI_OK != env->GlobalReference_Create(callbackObj, &callbackRef)) {
        IMSA_HILOGE("Failed to register %{public}s", type.c_str());
        return;
    }
    auto &cbVec = jsCbMap_[type];
    bool isDuplicate =
        std::any_of(cbVec.begin(), cbVec.end(), [env, callbackRef](const std::shared_ptr<CallbackObject> &obj) {
            ani_boolean isEqual = false;
            return (ANI_OK == env->Reference_StrictEquals(callbackRef, obj->ref, &isEqual)) && isEqual;
        });
    if (isDuplicate) {
        ani_status status;
        if ((status = env->GlobalReference_Delete(callbackRef)) != ANI_OK) {
            IMSA_HILOGI("delete reference failed");
        }
        IMSA_HILOGD("%{public}s is already registered", type.c_str());
        return;
    }
    cbVec.emplace_back(std::make_shared<CallbackObject>(cb, callbackRef));
    IMSA_HILOGI("Registered success type: %{public}s", type.c_str());
}
void InputMethodSettingImpl::UnregisterListener(std::string const &type, optional_view<uintptr_t> opq,
    bool &isUpdateFlag)
{
    ani_env *env = taihe::get_env();
    if (env == nullptr) {
        IMSA_HILOGE("ani_env is nullptr!");
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iter = jsCbMap_.find(type);
    if (iter == jsCbMap_.end()) {
        IMSA_HILOGE("%{public}s is not registered", type.c_str());
        return;
    }

    if (!opq.has_value()) {
        jsCbMap_.erase(iter);
        isUpdateFlag = true;
        return;
    }

    GlobalRefGuard guard(env, reinterpret_cast<ani_object>(opq.value()));
    if (!guard) {
        IMSA_HILOGE("Failed to unregister %{public}s, GlobalRefGuard is false!", type.c_str());
        return;
    }

    const auto pred = [env, targetRef = guard.get()](const std::shared_ptr<CallbackObject> &obj) {
        ani_boolean is_equal = false;
        return (ANI_OK == env->Reference_StrictEquals(targetRef, obj->ref, &is_equal)) && is_equal;
    };
    auto &callbacks = iter->second;
    const auto it = std::find_if(callbacks.begin(), callbacks.end(), pred);
    if (it != callbacks.end()) {
        callbacks.erase(it);
    }
    if (callbacks.empty()) {
        jsCbMap_.erase(iter);
        isUpdateFlag = true;
    }
}

std::vector<std::shared_ptr<CallbackObject>> InputMethodSettingImpl::GetCallbacks(const std::string &type)
{
    std::lock_guard<std::mutex> lock(mutex_);
    const auto iter = jsCbMap_.find(type);
    return iter == jsCbMap_.end() ? std::vector<std::shared_ptr<CallbackObject>> {} : iter->second;
}

void InputMethodSettingImpl::OnImeChangeCallback(const Property &property, const SubProperty &subProperty)
{
    auto cbVec = GetCallbacks("imeChange");
    for (auto &cb : cbVec) {
        auto &func =
            std::get<taihe::callback<void(InputMethodProperty_t const &, InputMethodSubtype_t const &)>>(cb->callback);
        func(PropertyConverter::ConvertProperty(property), PropertyConverter::ConvertSubProperty(subProperty));
    }
}

void InputMethodSettingImpl::OnImeChangeCallbackWithUserId(
    const Property &property, const SubProperty &subProperty, int32_t userId)
{
    if (userId < 0) {
        int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        set_business_error(JsUtils::Convert(errCode), "userId must greater than 0");
        return;
    }
    auto cbVec = GetCallbacks("imeChangeWithUserId");
    for (auto &cb : cbVec) {
        auto &func =
            std::get<taihe::callback<void(InputMethodProperty_t const &, InputMethodSubtype_t const &,
            int32_t)>>(cb->callback);
        func(PropertyConverter::ConvertProperty(property), PropertyConverter::ConvertSubProperty(subProperty), userId);
    }
}
void InputMethodSettingImpl::OnImeShowCallback(const ImeWindowInfo &info)
{
    if (info.panelInfo.panelType != PanelType::SOFT_KEYBOARD ||
        (info.panelInfo.panelFlag != FLG_FLOATING && info.panelInfo.panelFlag != FLG_FIXED)) {
        return;
    }
    std::string panelStatus;
    InputWindowInfo windowInfo = info.windowInfo;
    {
        std::lock_guard<std::mutex> lock(showingFlagMutex_);
        auto showingFlag = softKbShowingFlag_;
        // FLG_FIXED->FLG_FLOATING in show
        if (info.panelInfo.panelFlag == FLG_FLOATING && showingFlag == FLG_FIXED) {
            panelStatus = "imeHide";
            windowInfo.left = 0;
            windowInfo.top = 0;
            windowInfo.width = 0;
            windowInfo.height = 0;
        }
        // FLG_FLOATING->FLG_FIXED / show FLG_FIXED / rotating(resize) in FLG_FIXED show
        if (info.panelInfo.panelFlag == FLG_FIXED &&
            (showingFlag == FLG_FLOATING || showingFlag == FLG_CANDIDATE_COLUMN ||
                showingFlag == FLG_FIXED)) {
            panelStatus = "imeShow";
        }
        softKbShowingFlag_ = info.panelInfo.panelFlag;
    }
    if (!panelStatus.empty()) {
        OnPanelStatusChange(panelStatus, windowInfo);
    }
}

void InputMethodSettingImpl::OnImeHideCallback(const ImeWindowInfo &info)
{
    {
        std::lock_guard<std::mutex> lock(showingFlagMutex_);
        softKbShowingFlag_ = FLG_CANDIDATE_COLUMN;
    }
    if (info.panelInfo.panelType != PanelType::SOFT_KEYBOARD || info.panelInfo.panelFlag != PanelFlag::FLG_FIXED) {
        return;
    }
    OnPanelStatusChange("imeHide", info.windowInfo);
}

void InputMethodSettingImpl::OnPanelStatusChange(std::string const &type, const InputWindowInfo &info)
{
    auto cbVec = GetCallbacks(type);
    for (auto &cb : cbVec) {
        InputWindowInfo_t inputWindowInfo{ .name = info.name,
            .left = info.left,
            .top = info.top,
            .width = static_cast<long>(info.width),
            .height = static_cast<long>(info.height),
            .displayId = taihe::optional<int64_t>(std::in_place_t{}, static_cast<int64_t>(info.displayId)),
            .userId = taihe::optional<int32_t>(std::in_place_t{}, static_cast<int32_t>(info.userId)),
        };
        taihe::array<InputWindowInfo_t> arrInfo{ inputWindowInfo };
        auto &func = std::get<taihe::callback<void(taihe::array_view<InputWindowInfo_t>)>>(cb->callback);
        func(arrInfo);
    }
}

EnabledState_t InputMethodSettingImpl::GetInputMethodStateSync()
{
    int32_t errCode = ErrorCode::ERROR_EX_NULL_POINTER;
    OHOS::MiscServices::EnabledStatus status = OHOS::MiscServices::EnabledStatus::DISABLED;
    auto instance = InputMethodController::GetInstance();
    if (instance != nullptr) {
        IMSA_HILOGI("InputMethodController instance is not nullptr!");
        errCode = instance->GetInputMethodState(status);
    }
    if (errCode != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetInputMethodState failed!");
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        return EnumConvert::ConvertEnabledStatus(status);
    }
    IMSA_HILOGI("GetInputMethodState success!");
    return EnumConvert::ConvertEnabledStatus(status);
}

void InputMethodSettingImpl::EnableInputMethodSync(::taihe::string_view bundleName,
    ::taihe::string_view extensionName, ::ohos::inputMethod::EnabledState enabledState)
{
    OHOS::MiscServices::EnabledStatus status;
    auto instance = InputMethodController::GetInstance();
    if (instance == nullptr) {
        IMSA_HILOGE("GetInstance return nullptr!");
        return;
    }
    std::string tmpBundleName = std::string(bundleName);
    std::string tmpExtensionName = std::string(extensionName);
    if (tmpBundleName.empty() || tmpExtensionName.empty()) {
        IMSA_HILOGE("bundleName or extensionName is empty!");
        set_business_error(JsUtils::Convert(ErrorCode::ERROR_IME_NOT_FOUND),
            JsUtils::ToMessage(JsUtils::Convert(ErrorCode::ERROR_IME_NOT_FOUND)));
        return;
    }
    auto errCode = instance->EnableIme(tmpBundleName, tmpExtensionName,
        static_cast<OHOS::MiscServices::EnabledStatus>(enabledState.get_value()));
    if (errCode != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("EnableIme failed!");
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        return;
    }
    IMSA_HILOGI("EnableIme success!");
}

void InputMethodSettingImpl::EnableInputMethodByUserId(::taihe::string_view bundleName,
    ::taihe::string_view extensionName, ::ohos::inputMethod::EnabledState enabledState, optional_view<int32_t> userId)
{
    int32_t nativeUserId = -1;
    if (userId.has_value()) {
        nativeUserId = userId.value();
        if (nativeUserId < 0) {
            int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
            set_business_error(JsUtils::Convert(errCode), "userId must greater than 0");
            return;
        }
    }
    int32_t errCode = ErrorCode::ERROR_EX_NULL_POINTER;
    OHOS::MiscServices::EnabledStatus status;
    auto instance = InputMethodController::GetInstance();
    if (instance == nullptr) {
        IMSA_HILOGE("GetInstance return nullptr!");
        return;
    }
    errCode = instance->EnableIme(std::string(bundleName), std::string(extensionName),
        static_cast<OHOS::MiscServices::EnabledStatus>(enabledState.get_value()), nativeUserId);
    if (errCode != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("EnableImeByUserId failed!");
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        return;
    }
    IMSA_HILOGI("EnableImeByUserId success!");
}

CursorInfo_t InputMethodSettingImpl::GetCursorInfo(taihe::optional_view<int32_t> userId)
{
    int32_t nativeUserId = ImfCommonConst::DEFAULT_USER_ID;
    CursorInfo cursorInfo;
    if (userId.has_value()) {
        nativeUserId = userId.value();
        if (nativeUserId < 0) {
            int32_t errCode = ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
            set_business_error(JsUtils::Convert(errCode), "userId must be greater than or equal to 0");
            return PropertyConverter::ConvertCursorInfo(cursorInfo);
        }
    }

    int32_t errCode = ErrorCode::ERROR_EX_NULL_POINTER;
    auto instance = InputMethodController::GetInstance();
    if (instance != nullptr) {
        errCode = instance->GetCursorInfo(cursorInfo, nativeUserId);
    }
    if (errCode != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetCursorInfo failed, errCode:%{public}d!", errCode);
        set_business_error(JsUtils::Convert(errCode), JsUtils::ToMessage(JsUtils::Convert(errCode)));
        return PropertyConverter::ConvertCursorInfo(cursorInfo);
    }
    IMSA_HILOGI("GetCursorInfo success!");
    return PropertyConverter::ConvertCursorInfo(cursorInfo);
}

InputMethodProperty_t InputMethodSettingImpl::GetDefaultInputMethodAbility()
{
    InputMethodProperty_t inputMethodProperty {};
    std::shared_ptr<Property> property = nullptr;
    auto channel = ImeSystemCmdChannel::GetInstance();
    if (channel == nullptr) {
        return inputMethodProperty;
    }

    if (!(channel->IsSystemApp())) {
        IMSA_HILOGE("not system app");
        taihe::set_business_error(EXCEPTION_SYSTEM_PERMISSION, JsUtils::ToMessage(EXCEPTION_SYSTEM_PERMISSION));
        return inputMethodProperty;
    }

    int32_t ret = channel->GetDefaultImeCfg(property);
    if (ret != ErrorCode::NO_ERROR || property == nullptr) {
        IMSA_HILOGE("GetDefaultImeCfg failed, ret:%{public}d", ret);
        set_business_error(EXCEPTION_IMMS, JsUtils::ToMessage(EXCEPTION_IMMS));
        return inputMethodProperty;
    }
    inputMethodProperty = PropertyConverter::ConvertProperty(property);
    return inputMethodProperty;
}
} // namespace MiscServices
} // namespace OHOS