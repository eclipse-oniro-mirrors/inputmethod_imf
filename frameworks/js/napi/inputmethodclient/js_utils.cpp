/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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

#include "js_utils.h"

#include <algorithm>

#include "js_util.h"

namespace OHOS {
namespace MiscServices {
constexpr int32_t STR_MAX_LENGTH = 1024 * 1024 * 128; // 128MB
constexpr size_t STR_TAIL_LENGTH = 1;
constexpr size_t ARGC_MAX = 6;
constexpr size_t ARGC_ONE = 1;
const std::map<int32_t, std::string> JsUtils::ERROR_CODE_CONVERT_MESSAGE_MAP = {
    { EXCEPTION_PERMISSION, "the permissions check fails." },
    { EXCEPTION_SYSTEM_PERMISSION, "not system application." },
    { EXCEPTION_PARAMCHECK, "the parameters check fails." },
    { EXCEPTION_UNSUPPORTED, "capability not supported." },
    { EXCEPTION_PACKAGEMANAGER, "bundle manager error." },
    { EXCEPTION_IMENGINE, "input method engine error. Possible causes: 1.input method panel not created.\
        2.the input method application does not subscribe to related events." },
    { EXCEPTION_IMCLIENT, "input method client error. Possible causes: 1.the edit box is not focused.\
        2.no edit box is bound to current input method application.\
        3.ipc failed due to the large amount of data transferred or other reasons." },
    { EXCEPTION_IME, "not an input method application." },
    { EXCEPTION_CONFPERSIST, "configuration persistence error." },
    { EXCEPTION_CONTROLLER, "input method controller error.\
        Possible cause: create InputmethodController object failed." },
    { EXCEPTION_SETTINGS, "input method setter error. Possible cause: create InputmethodSetting object failed." },
    { EXCEPTION_IMMS, "input method manager service error. Possible cause: a system error, such as null pointer,\
        IPC exception." },
    { EXCEPTION_DETACHED, "input method client detached.\
        Possible cause: the attach operation must be performed first." },
    { EXCEPTION_DEFAULTIME, "not the preconfigured default input method." },
    { EXCEPTION_TEXT_PREVIEW_NOT_SUPPORTED, "text preview not supported." },
    { EXCEPTION_PANEL_NOT_FOUND, "the input method panel does not exist." },
    { EXCEPTION_WINDOW_MANAGER, "window manager service error." },
    { EXCEPTION_BASIC_MODE, "the input method is in basic mode." },
    { EXCEPTION_REQUEST_NOT_ACCEPT, "the other side does not accept the request." },
    { EXCEPTION_EDITABLE, "input method client is not editable." },
    { EXCEPTION_INVALID_PANEL_TYPE_FLAG, "invalid panel type or panel flag." },
    { EXCEPTION_IME_NOT_FOUND, "the input method is not found." },
    { EXCEPTION_OPERATE_DEFAULTIME, "current operation cannot be applied to the preconfigured default input method." },
    { EXCEPTION_INVALID_IMMERSIVE_EFFECT, "invalid immersive effect. \n\
        1.The gradient mode and the fluid light mode can only be used when the immersive mode is enabled.\n\
        2.The fluid light mode can only be used when the gradient mode is enabled.\n\
        3.When the gradient mode is not enabled, the gradient height can only be 0." },
    { EXCEPTION_PRECONDITION_REQUIRED, "this operation must be called after adjustPanelRect or resize." },
    { EXCEPTION_INVALID_DISPLAYID, "invalid display id." },
    { EXCEPTION_USER_NOT_EXIST, "the specified user dose not exist." },
    { EXCEPTION_USER_NOT_IN_FOREGROUND, "the specified user is not in the foreground." },
    { EXCEPTION_CROSS_USER_OPERATION_DENIED, "cross-user operation denied. Only user 0 applications are authorized "
                                             "for this operation" },
    { EXCEPTION_SYSTEM_PANEL_ERROR, "input method system panel error. Possible causes:"
        "1. the system panel not connected."
        "2. ipc failed due to the large amount of data transferred or other reasons."
        "3. the caller is not system panel." },
    { EXCEPTION_NOT_FOCUSED, "the caller is not a focused application." },
    { EXCEPTION_IME_EXTENSION_NOT_ALLOWED, "the input method extension is not allowed." },
    { EXCEPTION_INPUT_TYPE_NOT_SUPPORTED, "the input type is not supported." },
    { EXCEPTION_WINDOW_NOT_EXIST, "the specified window does not exist." },
    { EXCEPTION_WINDOW_NOT_SUPPORT_OPERATION, "the specified window does not support this operation.\
        Possible causes: multiple windows exist in the same application process." },
};

const std::map<int32_t, std::string> JsUtils::PARAMETER_TYPE = {
    { TYPE_UNDEFINED, "napi_undefine." },
    { TYPE_NULL, "napi_null." },
    { TYPE_BOOLEAN, "napi_boolean." },
    { TYPE_NUMBER, "napi_number." },
    { TYPE_STRING, "napi_string." },
    { TYPE_SYMBOL, "napi_symbol." },
    { TYPE_OBJECT, "napi_object." },
    { TYPE_FUNCTION, "napi_function." },
    { TYPE_EXTERNAL, "napi_external." },
    { TYPE_BIGINT, "napi_bigint." },
    { TYPE_ARRAY_BUFFER, "ArrayBuffer." },
    { TYPE_ARRAY, "napi_array." },
};

void JsUtils::ThrowException(napi_env env, int32_t err, const std::string &msg, TypeCode type)
{
    std::string errMsg = ToMessage(err);
    napi_value error;
    napi_value code;
    napi_value message;
    if (type == TypeCode::TYPE_NONE) {
        errMsg = errMsg + " " + msg;
        IMSA_HILOGE("THROW_ERROR message: %{public}s!", errMsg.c_str());
    } else {
        auto iter = PARAMETER_TYPE.find(type);
        if (iter != PARAMETER_TYPE.end()) {
            errMsg = errMsg + "The type of " + msg + " must be " + iter->second;
            IMSA_HILOGE("THROW_ERROR message: %{public}s!", errMsg.c_str());
        }
    }
    IMF_CALL_RETURN_VOID(napi_create_string_utf8(env, errMsg.c_str(), NAPI_AUTO_LENGTH, &message));
    IMF_CALL_RETURN_VOID(napi_create_error(env, nullptr, message, &error));
    IMF_CALL_RETURN_VOID(napi_create_int32(env, err, &code));
    IMF_CALL_RETURN_VOID(napi_set_named_property(env, error, "code", code));
    IMF_CALL_RETURN_VOID(napi_throw(env, error));
}

napi_value JsUtils::ToError(napi_env env, int32_t code, const std::string &msg)
{
    IMSA_HILOGD("ToError start");
    napi_value errorObj;
    IMF_CALL(napi_create_object(env, &errorObj));
    napi_value errorCode = nullptr;
    IMF_CALL(napi_create_int32(env, Convert(code), &errorCode));
    napi_value errorMessage = nullptr;
    std::string errMsg = ToMessage(Convert(code)) + " " + msg;
    IMF_CALL(napi_create_string_utf8(env, errMsg.c_str(), NAPI_AUTO_LENGTH, &errorMessage));
    IMF_CALL(napi_set_named_property(env, errorObj, "code", errorCode));
    IMF_CALL(napi_set_named_property(env, errorObj, "message", errorMessage));
    IMSA_HILOGD("ToError end");
    return errorObj;
}

int32_t JsUtils::Convert(int32_t code)
{
    IMSA_HILOGD("Convert start.");
    auto iter = ERROR_CODE_MAP.find(code);
    if (iter != ERROR_CODE_MAP.end()) {
        IMSA_HILOGD("ErrorCode: %{public}d", iter->second);
        return iter->second;
    }
    IMSA_HILOGD("Convert end.");
    return ERROR_CODE_QUERY_FAILED;
}

const std::string JsUtils::ToMessage(int32_t code)
{
    IMSA_HILOGD("ToMessage start");
    auto iter = ERROR_CODE_CONVERT_MESSAGE_MAP.find(code);
    if (iter != ERROR_CODE_CONVERT_MESSAGE_MAP.end()) {
        IMSA_HILOGD("ErrorMessage: %{public}s", (iter->second).c_str());
        return iter->second;
    }
    return "error is out of definition.";
}

bool JsUtils::Equals(napi_env env, napi_value value, napi_ref copy, std::thread::id threadId)
{
    if (copy == nullptr) {
        return value == nullptr;
    }

    if (threadId != std::this_thread::get_id()) {
        IMSA_HILOGD("napi_value can not be compared");
        return false;
    }

    napi_value copyValue = nullptr;
    napi_get_reference_value(env, copy, &copyValue);

    bool isEquals = false;
    napi_strict_equals(env, value, copyValue, &isEquals);
    IMSA_HILOGD("value compare result: %{public}d", isEquals);
    return isEquals;
}

void *JsUtils::GetNativeSelf(napi_env env, napi_callback_info info)
{
    size_t argc = ARGC_MAX;
    void *native = nullptr;
    napi_value self = nullptr;
    napi_value argv[ARGC_MAX] = { nullptr };
    napi_status status = napi_invalid_arg;
    napi_get_cb_info(env, info, &argc, argv, &self, nullptr);
    CHECK_RETURN((self != nullptr && argc <= ARGC_MAX), "napi_get_cb_info failed!", nullptr);

    status = napi_unwrap(env, self, &native);
    CHECK_RETURN((status == napi_ok && native != nullptr), "napi_unwrap failed!", nullptr);
    return native;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, int32_t &out)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    CHECK_RETURN((status == napi_ok) && (type == napi_number), "invalid type", napi_generic_failure);
    return napi_get_value_int32(env, in, &out);
}

/* napi_value <-> uint32_t */
napi_status JsUtils::GetValue(napi_env env, napi_value in, uint32_t &out)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    CHECK_RETURN((status == napi_ok) && (type == napi_number), "invalid type", napi_generic_failure);
    return napi_get_value_uint32(env, in, &out);
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, bool &out)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    CHECK_RETURN((status == napi_ok) && (type == napi_boolean), "invalid type", napi_generic_failure);
    return napi_get_value_bool(env, in, &out);
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, double &out)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    CHECK_RETURN((status == napi_ok) && (type == napi_number), "invalid double type", napi_generic_failure);
    return napi_get_value_double(env, in, &out);
}

/* napi_value <-> std::string */
napi_status JsUtils::GetValue(napi_env env, napi_value in, std::string &out)
{
    IMSA_HILOGD("JsUtils get string value in.");
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    CHECK_RETURN((status == napi_ok) && (type == napi_string), "invalid type", napi_generic_failure);

    size_t maxLen = STR_MAX_LENGTH;
    status = napi_get_value_string_utf8(env, in, NULL, 0, &maxLen);
    if (maxLen <= 0) {
        return status;
    }

    if (maxLen > STR_MAX_LENGTH) {
        IMSA_HILOGE("string length is too long, maxLen: %{public}zu.", maxLen);
        return napi_generic_failure;
    }
    IMSA_HILOGD("napi_value -> std::string get length %{public}zu", maxLen);
    char *buf = new (std::nothrow) char[maxLen + STR_TAIL_LENGTH];
    if (buf != nullptr) {
        size_t len = 0;
        status = napi_get_value_string_utf8(env, in, buf, maxLen + STR_TAIL_LENGTH, &len);
        if (status == napi_ok) {
            buf[len] = 0;
            out = std::string(buf);
        }
        delete[] buf;
    } else {
        status = napi_generic_failure;
    }
    return status;
}

/* napi_value <-> std::unordered_map<string, string> */
napi_status JsUtils::GetValue(napi_env env, napi_value in, std::unordered_map<std::string, PrivateDataValue> &out)
{
    napi_valuetype type = napi_undefined;
    napi_status status = napi_typeof(env, in, &type);
    PARAM_CHECK_RETURN(env, type != napi_undefined, "param is undefined.", TYPE_NONE, napi_generic_failure);

    napi_value keys = nullptr;
    napi_get_property_names(env, in, &keys);
    uint32_t arrLen = 0;
    status = napi_get_array_length(env, keys, &arrLen);
    if (status != napi_ok) {
        IMSA_HILOGE("napi_get_array_length error");
        return status;
    }
    // 5 means max private command count.
    PARAM_CHECK_RETURN(env, arrLen <= 5 && arrLen > 0, "privateCommand must more than 0 and less than 5.", TYPE_NONE,
        napi_generic_failure);
    IMSA_HILOGD("length : %{public}u", arrLen);
    for (size_t iter = 0; iter < arrLen; ++iter) {
        napi_value key = nullptr;
        status = napi_get_element(env, keys, iter, &key);
        CHECK_RETURN(status == napi_ok, "napi_get_element error", status);

        napi_value value = nullptr;
        status = napi_get_property(env, in, key, &value);
        CHECK_RETURN(status == napi_ok, "napi_get_property error", status);

        std::string keyStr;
        status = GetValue(env, key, keyStr);
        CHECK_RETURN(status == napi_ok, "GetValue keyStr error", status);

        PrivateDataValue privateCommand;
        status = GetValue(env, value, privateCommand);
        CHECK_RETURN(status == napi_ok, "GetValue privateCommand error", status);
        out.emplace(keyStr, privateCommand);
    }
    return status;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, PrivateDataValue &out)
{
    napi_valuetype valueType = napi_undefined;
    napi_status status = napi_typeof(env, in, &valueType);
    CHECK_RETURN(status == napi_ok, "napi_typeof error", napi_generic_failure);
    if (valueType == napi_string) {
        std::string privateDataStr;
        status = GetValue(env, in, privateDataStr);
        CHECK_RETURN(status == napi_ok, "GetValue napi_string error", napi_generic_failure);
        out.emplace<std::string>(privateDataStr);
    } else if (valueType == napi_boolean) {
        bool privateDataBool = false;
        status = GetValue(env, in, privateDataBool);
        CHECK_RETURN(status == napi_ok, "GetValue napi_boolean error", napi_generic_failure);
        out.emplace<bool>(privateDataBool);
    } else if (valueType == napi_number) {
        int32_t privateDataInt = 0;
        status = GetValue(env, in, privateDataInt);
        CHECK_RETURN(status == napi_ok, "GetValue napi_number error", napi_generic_failure);
        out.emplace<int32_t>(privateDataInt);
    } else {
        PARAM_CHECK_RETURN(env, false, "value type must be string | boolean | number", TYPE_NONE, napi_generic_failure);
    }
    return status;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, const std::string &type, napi_value &out)
{
    napi_valuetype valueType = napi_undefined;
    napi_status status = napi_typeof(env, in, &valueType);
    if ((status == napi_ok) && (valueType == napi_object)) {
        status = napi_get_named_property(env, in, type.c_str(), &out);
        return status;
    }
    return napi_generic_failure;
}

/* napi_value <-> PanelInfo */
napi_status JsUtils::GetValue(napi_env env, napi_value in, PanelInfo &out)
{
    IMSA_HILOGD("napi_value -> PanelInfo ");
    napi_value propType = nullptr;
    napi_status status = napi_get_named_property(env, in, "type", &propType);
    CHECK_RETURN((status == napi_ok), "no property type ", status);
    int32_t panelType = 0;
    status = GetValue(env, propType, panelType);
    CHECK_RETURN((status == napi_ok), "no value of type ", status);

    // PanelFlag is optional, defaults to FLG_FIXED when empty.
    int32_t panelFlag = static_cast<int32_t>(PanelFlag::FLG_FIXED);
    napi_value panelFlagObj = nullptr;
    status = napi_get_named_property(env, in, "flag", &panelFlagObj);
    if (status == napi_ok) {
        JsUtils::GetValue(env, panelFlagObj, panelFlag);
    }

    out.panelType = PanelType(panelType);
    out.panelFlag = PanelFlag(panelFlag);
    return napi_ok;
}

napi_value JsUtils::GetValue(napi_env env, const std::vector<InputWindowInfo> &in)
{
    napi_value array = nullptr;
    uint32_t index = 0;
    napi_create_array(env, &array);
    if (array == nullptr) {
        IMSA_HILOGE("create array failed");
        return array;
    }
    for (const auto &info : in) {
        napi_value jsInfo = GetValue(env, info);
        napi_set_element(env, array, index, jsInfo);
        ++index;
    }
    return array;
}

napi_value JsUtils::GetValue(napi_env env, const InputWindowInfo &in)
{
    napi_value info = nullptr;
    napi_create_object(env, &info);

    napi_value name = nullptr;
    napi_create_string_utf8(env, in.name.c_str(), in.name.size(), &name);
    napi_set_named_property(env, info, "name", name);

    napi_value left = nullptr;
    napi_create_int32(env, in.left, &left);
    napi_set_named_property(env, info, "left", left);

    napi_value top = nullptr;
    napi_create_int32(env, in.top, &top);
    napi_set_named_property(env, info, "top", top);

    napi_value width = nullptr;
    napi_create_uint32(env, in.width, &width);
    napi_set_named_property(env, info, "width", width);

    napi_value height = nullptr;
    napi_create_uint32(env, in.height, &height);
    napi_set_named_property(env, info, "height", height);

    napi_value displayId = nullptr;
    napi_create_uint32(env, static_cast<uint32_t>(in.displayId), &displayId);
    napi_set_named_property(env, info, "displayId", displayId);

    napi_value userId = nullptr;
    napi_create_uint32(env, in.userId, &userId);
    napi_set_named_property(env, info, "userId", userId);

    return info;
}

napi_status JsUtils::GetValue(napi_env env, const std::string &in, napi_value &out)
{
    return napi_create_string_utf8(env, in.c_str(), in.size(), &out);
}

napi_value JsUtils::GetJsPrivateCommand(napi_env env, const std::unordered_map<std::string, PrivateDataValue> &in)
{
    napi_value jsPrivateCommand = nullptr;
    IMF_CALL(napi_create_object(env, &jsPrivateCommand));
    for (const auto &iter : in) {
        size_t idx = iter.second.index();
        napi_value value = nullptr;
        if (idx == static_cast<size_t>(PrivateDataValueType::VALUE_TYPE_STRING)) {
            auto stringValue = std::get_if<std::string>(&iter.second);
            if (stringValue != nullptr) {
                IMF_CALL(napi_create_string_utf8(env, (*stringValue).c_str(), (*stringValue).size(), &value));
            }
        } else if (idx == static_cast<size_t>(PrivateDataValueType::VALUE_TYPE_BOOL)) {
            auto boolValue = std::get_if<bool>(&iter.second);
            if (boolValue != nullptr) {
                IMF_CALL(napi_get_boolean(env, *boolValue, &value));
            }
        } else if (idx == static_cast<size_t>(PrivateDataValueType::VALUE_TYPE_NUMBER)) {
            auto numberValue = std::get_if<int32_t>(&iter.second);
            if (numberValue != nullptr) {
                IMF_CALL(napi_create_int32(env, *numberValue, &value));
            }
        }
        IMF_CALL(napi_set_named_property(env, jsPrivateCommand, iter.first.c_str(), value));
    }
    return jsPrivateCommand;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, Rosen::Rect &out)
{
    bool ret = JsUtil::Object::ReadProperty(env, in, "left", out.posX_);
    ret = ret && JsUtil::Object::ReadProperty(env, in, "top", out.posY_);
    ret = ret && JsUtil::Object::ReadProperty(env, in, "width", out.width_);
    ret = ret && JsUtil::Object::ReadProperty(env, in, "height", out.height_);
    return ret ? napi_ok : napi_generic_failure;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, RegisterOptions &out)
{
    if (!JsUtil::HasProperty(env, in, "inputPatternTypes")) {
        return napi_ok;
    }
    napi_value patternTypes = nullptr;
    napi_get_named_property(env, in, "inputPatternTypes", &patternTypes);
    auto valueType = JsUtil::GetType(env, patternTypes);
    bool isArray = false;
    if (valueType == napi_object) {
        napi_is_array(env, patternTypes, &isArray);
    }
    PARAM_CHECK_RETURN(env, isArray || valueType == napi_undefined, "inputPatternTypes must be an array or undefined!",
        TYPE_NONE, napi_generic_failure);
    if (valueType == napi_undefined) {
        return napi_ok;
    }
    std::vector<int32_t> types;
    PARAM_CHECK_RETURN(env, JsUtil::GetValue(env, patternTypes, types) && !types.empty(),
        "inputPatternTypes must be a non-empty int array!", TYPE_NONE, napi_generic_failure);
    for (int32_t pattern : types) {
        PARAM_CHECK_RETURN(env, IsValidInputPattern(pattern), "inputPatternTypes contains invalid value!", TYPE_NONE,
            napi_generic_failure);
    }
    out.inputPatternTypes = std::move(types);
    return napi_ok;
}

napi_status JsUtils::GetSelectRange(napi_env env, napi_value in, int32_t &start, int32_t &end)
{
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, in, &valueType);
    PARAM_CHECK_RETURN(env, valueType == napi_object, "range type must be Range!", TYPE_NONE, napi_generic_failure);
    napi_value napiValue = nullptr;
    auto status = napi_get_named_property(env, in, "start", &napiValue);
    PARAM_CHECK_RETURN(env, status == napi_ok, "start of range cannot empty and must be number.", TYPE_NONE, status);
    status = JsUtils::GetValue(env, napiValue, start);
    PARAM_CHECK_RETURN(env, status == napi_ok, "failed to get start value!", TYPE_NONE, status);
    status = napi_get_named_property(env, in, "end", &napiValue);
    PARAM_CHECK_RETURN(env, status == napi_ok, "end of range cannot empty and must be number.", TYPE_NONE, status);
    status = JsUtils::GetValue(env, napiValue, end);
    PARAM_CHECK_RETURN(env, status == napi_ok, "failed to get end value!", TYPE_NONE, status);
    PARAM_CHECK_RETURN(env, start >= 0 && end >= 0, "start and end cannot be less than 0!", TYPE_NONE,
        napi_generic_failure);
    PARAM_CHECK_RETURN(env, end >= start, "end cannot be less than start!", TYPE_NONE, napi_generic_failure);
    return napi_ok;
}

napi_status JsUtils::GetSelectMovement(napi_env env, napi_value in, int32_t &direction)
{
    napi_valuetype valueType = napi_undefined;
    napi_typeof(env, in, &valueType);
    PARAM_CHECK_RETURN(env, valueType == napi_object, "movement type must be Movement!", TYPE_NONE,
        napi_generic_failure);
    napi_value napiValue = nullptr;
    auto status = napi_get_named_property(env, in, "direction", &napiValue);
    PARAM_CHECK_RETURN(env, status == napi_ok, "direction must be exist!", TYPE_NONE, status);
    status = JsUtils::GetValue(env, napiValue, direction);
    PARAM_CHECK_RETURN(env, status == napi_ok, "direction type must be Direction!", TYPE_NONE, status);
    PARAM_CHECK_RETURN(env, OHOS::MiscServices::IsValidCursorDirection(direction), "direction is out of valid range!",
        TYPE_NONE, napi_generic_failure);
    return napi_ok;
}

napi_value JsUtils::GetValue(napi_env env, const Rosen::Rect &in)
{
    napi_value jsObject = nullptr;
    napi_create_object(env, &jsObject);
    bool ret = JsUtil::Object::WriteProperty(env, jsObject, "left", in.posX_);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "top", in.posY_);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "width", in.width_);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "height", in.height_);
    return ret ? jsObject : JsUtil::Const::Null(env);
}

napi_value JsUtils::GetValue(napi_env env, const CursorInfo &in)
{
    napi_value jsObject = nullptr;
    napi_create_object(env, &jsObject);
    bool ret = JsUtil::Object::WriteProperty(env, jsObject, "left", in.left);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "top", in.top);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "width", in.width);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "height", in.height);
    ret = ret && JsUtil::Object::WriteProperty(env, jsObject, "displayId", static_cast<int64_t>(in.displayId));
    return ret ? jsObject : JsUtil::Const::Null(env);
}

napi_value JsUtils::GetValue(napi_env env, const std::vector<uint8_t> &in)
{
    JsUtil::ScopeGuard scopeGuard(env);
    void *data = nullptr;
    napi_value arrayBuffer = nullptr;
    size_t length = in.size();
    IMF_CALL(napi_create_arraybuffer(env, length, &data, &arrayBuffer));
    // 0 means the size of data.
    CHECK_RETURN(length != 0, "Data size is 0.", arrayBuffer);
    size_t safeLength = std::min(length, in.size());
    if (memcpy_s(data, length, reinterpret_cast<const void *>(in.data()), safeLength) != 0) {
        return nullptr;
    }
    return arrayBuffer;
}

napi_status JsUtils::GetValue(napi_env env, napi_value in, std::vector<uint8_t> &out)
{
    size_t length = 0;
    void *data = nullptr;
    auto status = napi_get_arraybuffer_info(env, in, &data, &length);
    if (status != napi_ok) {
        IMSA_HILOGE("Get ArrayBuffer info failed!");
        return status;
    }
    if (data == nullptr && length == 0) {
        IMSA_HILOGI("Empty ArrayBuffer!");
        out.clear();
        return napi_ok;
    }
    if (data == nullptr) {
        IMSA_HILOGE("ArrayBuffer data is nullptr!");
        return napi_generic_failure;
    }
    IMSA_HILOGD("ArrayBuffer data size: %{public}zu.", length);
    out.assign(reinterpret_cast<const uint8_t *>(data), reinterpret_cast<const uint8_t *>(data) + length);
    return napi_ok;
}

napi_status JsUtils::GetMessageHandlerCallbackParam(napi_value *argv,
    const std::shared_ptr<JSMsgHandlerCallbackObject> &jsMessageHandler, const ArrayBuffer &arrayBuffer, size_t size)
{
    if (argv == nullptr) {
        IMSA_HILOGE("argv is nullptr!.");
        return napi_generic_failure;
    }
    if (size <= ARGC_ONE) {
        IMSA_HILOGE("argv size is less than 2!.");
        return napi_generic_failure;
    }
    if (jsMessageHandler == nullptr) {
        IMSA_HILOGE("jsMessageHandler is nullptr!.");
        return napi_generic_failure;
    }
    napi_value jsMsgId = nullptr;
    JsUtil::ScopeGuard scopeGuard(jsMessageHandler->env_);
    auto status = napi_create_string_utf8(
        jsMessageHandler->env_, arrayBuffer.msgId.c_str(), NAPI_AUTO_LENGTH, &jsMsgId);
    if (status != napi_ok) {
        IMSA_HILOGE("napi_create_string_utf8 failed!.");
        return napi_generic_failure;
    }
    // 0 means the first param index of callback.
    argv[0] = { jsMsgId };
    if (arrayBuffer.jsArgc > ARGC_ONE) {
        napi_value jsMsgParam = JsUtils::GetValue(jsMessageHandler->env_, arrayBuffer.msgParam);
        if (jsMsgParam == nullptr) {
            IMSA_HILOGE("Get js messageParam object failed!.");
            return napi_generic_failure;
        }
        // 0 means the second param index of callback.
        argv[1] = { jsMsgParam };
    }
    return napi_ok;
}
} // namespace MiscServices
} // namespace OHOS