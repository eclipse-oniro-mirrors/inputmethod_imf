/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "inputmethod_controller_capi.h"

#include <map>
#include <mutex>

#include "global.h"
#include "input_method_controller.h"
#include "input_method_utils.h"
#include "native_inputmethod_types.h"
#include "native_inputmethod_utils.h"
#include "native_object_registry.h"
#include "native_session_guard.h"
#include "native_text_changed_listener.h"
#include "node_module_inner.h"
#include "securec.h"
#include "text_editor_proxy_manager.h"
#include "ui_content.h"
using namespace OHOS::MiscServices;
#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

struct InputMethod_InputMethodProxy {
    InputMethod_TextEditorProxy *textEditor = nullptr;
    OHOS::sptr<NativeTextChangedListener> listener = nullptr;
    bool attached = false;
};

InputMethod_ErrorCode OH_InputMethodController_InjectText(const char *text, uint32_t textLen)
{
    if (text == nullptr || textLen > ImfCommonConst::MAX_INJECT_TEXT_SIZE) {
        return IME_ERR_PARAMCHECK;
    }
    auto controller = InputMethodController::GetInstance();
    if (controller == nullptr) {
        return IME_ERR_IMMS;
    }
    auto ret = controller->ExecTextInteraction(std::string(text, textLen));
    return ErrorCodeConvert(ret);
}

InputMethod_ErrorCode OH_InputMethodController_InjectTextWithWindowId(
    int32_t windowId, const char *text, uint32_t textLen)
{
    if (windowId < 0 || text == nullptr || textLen > ImfCommonConst::MAX_INJECT_TEXT_SIZE) {
        return IME_ERR_PARAMCHECK;
    }
    auto controller = InputMethodController::GetInstance();
    if (controller == nullptr) {
        return IME_ERR_IMMS;
    }
    auto ret = controller->InjectText(static_cast<uint32_t>(windowId), std::string(text, textLen));
    return ErrorCodeConvert(ret);
}

InputMethod_InputMethodProxy *g_inputMethodProxy = nullptr;
std::mutex g_textEditorProxyMapMutex;

InputMethod_ErrorCode IsValidInputMethodProxy(const InputMethod_InputMethodProxy *inputMethodProxy)
{
    if (inputMethodProxy == nullptr) {
        IMSA_HILOGE("inputMethodProxy is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
    if (g_inputMethodProxy == nullptr) {
        IMSA_HILOGE("g_inputMethodProxy is nullptr");
        return IME_ERR_DETACHED;
    }

    if (g_inputMethodProxy != inputMethodProxy) {
        IMSA_HILOGE("g_inputMethodProxy is not equal to inputMethodProxy");
        return IME_ERR_PARAMCHECK;
    }

    if (!(g_inputMethodProxy->attached)) {
        IMSA_HILOGE("g_inputMethodProxy is not attached");
        return IME_ERR_DETACHED;
    }

    return IME_ERR_OK;
}
static InputMethod_ErrorCode GetInputMethodProxy(InputMethod_TextEditorProxy *textEditor)
{
    std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
    if (TextEditorProxyManager::GetInstance().GetWeak(textEditor).expired()) {
        IMSA_HILOGE("TextEditorProxy was destroyed before attach.");
        return IME_ERR_IMCLIENT;
    }
    if (g_inputMethodProxy != nullptr && textEditor == g_inputMethodProxy->textEditor) {
        return IME_ERR_OK;
    }

    OHOS::sptr<NativeTextChangedListener> listener = new (std::nothrow) NativeTextChangedListener(textEditor);
    if (listener == nullptr) {
        IMSA_HILOGE("new NativeTextChangedListener failed");
        return IME_ERR_NULL_POINTER;
    }

    auto tmpInputMethodProxy = new (std::nothrow) InputMethod_InputMethodProxy({ textEditor, listener });
    if (tmpInputMethodProxy == nullptr) {
        IMSA_HILOGE("new InputMethod_InputMethodProxy failed");
        listener = nullptr;
        return IME_ERR_NULL_POINTER;
    }

    if (g_inputMethodProxy != nullptr) {
        g_inputMethodProxy->listener = nullptr;
        delete g_inputMethodProxy;
        g_inputMethodProxy = nullptr;
        IMSA_HILOGI("old InputMethod_InputMethodProxy is released");
    }
    g_inputMethodProxy = tmpInputMethodProxy;
    return IME_ERR_OK;
}
#define CHECK_MEMBER_NULL(textEditor, member)         \
    do {                                              \
        if ((textEditor)->member.load() == nullptr) { \
            IMSA_HILOGE(#member " is nullptr");       \
            return IME_ERR_NULL_POINTER;              \
        }                                             \
    } while (0)
static int32_t IsValidTextEditorProxy(InputMethod_TextEditorProxy *textEditor)
{
    if (textEditor == nullptr) {
        IMSA_HILOGE("textEditor is nullptr");
        return IME_ERR_NULL_POINTER;
    }

    CHECK_MEMBER_NULL(textEditor, getTextConfigFunc);
    CHECK_MEMBER_NULL(textEditor, insertTextFunc);
    CHECK_MEMBER_NULL(textEditor, deleteForwardFunc);
    CHECK_MEMBER_NULL(textEditor, deleteBackwardFunc);
    CHECK_MEMBER_NULL(textEditor, sendKeyboardStatusFunc);
    CHECK_MEMBER_NULL(textEditor, sendEnterKeyFunc);
    CHECK_MEMBER_NULL(textEditor, moveCursorFunc);
    CHECK_MEMBER_NULL(textEditor, handleSetSelectionFunc);
    CHECK_MEMBER_NULL(textEditor, handleExtendActionFunc);
    CHECK_MEMBER_NULL(textEditor, getLeftTextOfCursorFunc);
    CHECK_MEMBER_NULL(textEditor, getRightTextOfCursorFunc);
    CHECK_MEMBER_NULL(textEditor, getTextIndexAtCursorFunc);
    CHECK_MEMBER_NULL(textEditor, receivePrivateCommandFunc);
    CHECK_MEMBER_NULL(textEditor, setPreviewTextFunc);
    CHECK_MEMBER_NULL(textEditor, finishTextPreviewFunc);
    return IME_ERR_OK;
}

static TextConfig ConstructTextConfig(const InputMethod_TextConfig &config)
{
    TextConfig textConfig;
    textConfig.inputAttribute.inputPattern = static_cast<InputMethod_TextInputType>(config.inputType);
    textConfig.inputAttribute.enterKeyType = static_cast<InputMethod_EnterKeyType>(config.enterKeyType);
    textConfig.inputAttribute.isTextPreviewSupported = config.previewTextSupported;
    textConfig.cursorInfo.left = config.cursorInfo.left;
    textConfig.cursorInfo.top = config.cursorInfo.top;
    textConfig.cursorInfo.width = config.cursorInfo.width;
    textConfig.cursorInfo.height = config.cursorInfo.height;
    textConfig.range.start = config.selectionStart;
    textConfig.range.end = config.selectionEnd;
    textConfig.windowId = config.windowId;
    textConfig.positionY = config.avoidInfo.positionY;
    textConfig.height = config.avoidInfo.height;
    auto placeholderLength = config.placeholderLength;
    if (placeholderLength > MAX_PLACEHOLDER_INPUT_SIZE) {
        IMSA_HILOGE("placeholderLength %{public}zu exceeds max %{public}zu, clamped.",
            placeholderLength, MAX_PLACEHOLDER_INPUT_SIZE);
        placeholderLength = MAX_PLACEHOLDER_INPUT_SIZE;
    }
    if (placeholderLength > 0 && config.placeholder[placeholderLength - 1] == UTF16_ENDING_SYMBOL) {
        placeholderLength = placeholderLength - 1;
    }
    auto abilityNameLength = config.abilityNameLength;
    if (abilityNameLength > MAX_ABILITY_NAME_INPUT_SIZE) {
        IMSA_HILOGE("abilityNameLength %{public}zu exceeds max %{public}zu, clamped.",
            abilityNameLength, MAX_ABILITY_NAME_INPUT_SIZE);
        abilityNameLength = MAX_ABILITY_NAME_INPUT_SIZE;
    }
    if (abilityNameLength > 0 && config.abilityName[abilityNameLength - 1] == UTF16_ENDING_SYMBOL) {
        abilityNameLength = abilityNameLength - 1;
    }
    textConfig.inputAttribute.placeholder = std::u16string(config.placeholder, placeholderLength);
    textConfig.inputAttribute.abilityName = std::u16string(config.abilityName, abilityNameLength);
    textConfig.inputAttribute.consumeKeyEvents = config.consumeKeyEvents;
    return textConfig;
}

static InputMethod_ErrorCode ReadTextConfig(InputMethod_TextEditorProxy *textEditorProxy, TextConfig &textConfig)
{
    NativeObjectScope<InputMethod_TextConfig> configScope;
    auto config = configScope.Get();
    if (config == nullptr) {
        IMSA_HILOGE("Failed to allocate callback TextConfig.");
        return IME_ERR_NULL_POINTER;
    }
    auto getTextConfig = textEditorProxy->getTextConfigFunc.load();
    if (getTextConfig == nullptr) {
        IMSA_HILOGE("getTextConfigFunc is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    getTextConfig(textEditorProxy, config);
    configScope.Close();
    if (TextEditorProxyManager::GetInstance().GetWeak(textEditorProxy).expired()) {
        IMSA_HILOGE("Editor was destroyed during GetTextConfig; attach cancelled.");
        return IME_ERR_IMCLIENT;
    }
    textConfig = ConstructTextConfig(*config);
    return IME_ERR_OK;
}

static InputMethod_ErrorCode PerformAttach(InputMethod_TextEditorProxy *textEditorProxy,
    const AttachOptions &attachOptions, const TextConfig &textConfig,
    InputMethod_InputMethodProxy **inputMethodProxy)
{
    auto controller = InputMethodController::GetInstance();
    if (controller == nullptr) {
        IMSA_HILOGE("controller is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    OHOS::sptr<NativeTextChangedListener> listener = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
        if (g_inputMethodProxy == nullptr || g_inputMethodProxy->textEditor != textEditorProxy) {
            IMSA_HILOGE("TextEditorProxy is no longer current; attach cancelled.");
            return IME_ERR_IMCLIENT;
        }
        listener = g_inputMethodProxy->listener;
    }
    int32_t err = controller->Attach(listener, attachOptions, textConfig, ClientType::CAPI);
    if (err != ErrorCode::NO_ERROR) {
        return ErrorCodeConvert(err);
    }
    {
        std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
        if (g_inputMethodProxy == nullptr || g_inputMethodProxy->listener != listener) {
            IMSA_HILOGE("Attach failed, g_inputMethodProxy has been updated by other thread");
            return IME_ERR_IMCLIENT;
        }
        g_inputMethodProxy->attached = g_inputMethodProxy->textEditor != nullptr;
        if (!g_inputMethodProxy->attached) {
            IMSA_HILOGW("TextEditorProxy was destroyed during attach. Call OH_InputMethodController_Detach.");
        }
        *inputMethodProxy = g_inputMethodProxy;
    }
    return IME_ERR_OK;
}

InputMethod_ErrorCode OH_InputMethodController_AttachWithUIContext(ArkUI_ContextHandle context,
    InputMethod_TextEditorProxy *textEditorProxy, InputMethod_AttachOptions *options,
    InputMethod_InputMethodProxy **inputMethodProxy)
{
    NativeSessionGuard sessionGuard;
    if (!sessionGuard.IsAcquired()) {
        IMSA_HILOGE("Concurrent or reentrant C session operation rejected; wait for the current operation to finish.");
        return IME_ERR_IMCLIENT;
    }
    auto editorLease = TextEditorProxyManager::GetInstance().GetWeak(textEditorProxy).lock();
    IMSA_HILOGD("start");
    if (context == nullptr || (IsValidTextEditorProxy(editorLease.get()) != IME_ERR_OK) || options == nullptr ||
        inputMethodProxy == nullptr) {
        IMSA_HILOGE("invalid parameter");
        return IME_ERR_NULL_POINTER;
    }

    auto optionsLease = NativeObjectRegistry<InputMethod_AttachOptions>::GetInstance().Get(options);
    if (optionsLease == nullptr) {
        IMSA_HILOGE("Attach options are unregistered or destroyed.");
        return IME_ERR_PARAMCHECK;
    }

    auto *uiContext = reinterpret_cast<ArkUI_Context*>(context);
    int32_t id = OHOS::Ace::UIContent::GetUIContentWindowID(uiContext->id);
    if (id < 0) {
        IMSA_HILOGE("failed to get windowId with instanceId: %{public}d", uiContext->id);
        return IME_ERR_PARAMCHECK;
    }
    auto windowId = static_cast<uint32_t>(id);

    InputMethod_ErrorCode errCode = GetInputMethodProxy(textEditorProxy);
    if (errCode != IME_ERR_OK) {
        return errCode;
    }

    TextConfig textConfig;
    errCode = ReadTextConfig(textEditorProxy, textConfig);
    if (errCode != IME_ERR_OK) {
        return errCode;
    }
    textConfig.windowId = windowId;

    AttachOptions attachOptions;
    attachOptions.isShowKeyboard = options->showKeyboard;
    attachOptions.requestKeyboardReason =
        static_cast<RequestKeyboardReason>(static_cast<int32_t>(options->requestKeyboardReason));

    return PerformAttach(textEditorProxy, attachOptions, textConfig, inputMethodProxy);
}

InputMethod_ErrorCode OH_InputMethodController_Attach(InputMethod_TextEditorProxy *textEditor,
    InputMethod_AttachOptions *options, InputMethod_InputMethodProxy **inputMethodProxy)
{
    NativeSessionGuard sessionGuard;
    if (!sessionGuard.IsAcquired()) {
        IMSA_HILOGE("Concurrent or reentrant C session operation rejected; wait for the current operation to finish.");
        return IME_ERR_IMCLIENT;
    }
    auto editorLease = TextEditorProxyManager::GetInstance().GetWeak(textEditor).lock();
    IMSA_HILOGD("start");
    if ((IsValidTextEditorProxy(editorLease.get()) != IME_ERR_OK) || options == nullptr ||
        inputMethodProxy == nullptr) {
        IMSA_HILOGE("invalid parameter");
        return IME_ERR_NULL_POINTER;
    }

    auto optionsLease = NativeObjectRegistry<InputMethod_AttachOptions>::GetInstance().Get(options);
    if (optionsLease == nullptr) {
        IMSA_HILOGE("Attach options are unregistered or destroyed.");
        return IME_ERR_PARAMCHECK;
    }

    InputMethod_ErrorCode errCode = GetInputMethodProxy(textEditor);
    if (errCode != IME_ERR_OK) {
        return errCode;
    }

    NativeObjectScope<InputMethod_TextConfig> configScope;
    auto config = configScope.Get();
    if (config == nullptr) {
        IMSA_HILOGE("Failed to allocate callback TextConfig.");
        return IME_ERR_NULL_POINTER;
    }
    auto getTextConfig = textEditor->getTextConfigFunc.load();
    if (getTextConfig == nullptr) {
        IMSA_HILOGE("getTextConfigFunc is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    getTextConfig(textEditor, config);
    configScope.Close();
    if (TextEditorProxyManager::GetInstance().GetWeak(textEditor).expired()) {
        IMSA_HILOGE("Editor was destroyed during GetTextConfig; attach cancelled.");
        return IME_ERR_IMCLIENT;
    }

    auto textConfig = ConstructTextConfig(*config);

    AttachOptions attachOptions;
    attachOptions.isShowKeyboard = options->showKeyboard;
    attachOptions.requestKeyboardReason =
        static_cast<RequestKeyboardReason>(static_cast<int32_t>(options->requestKeyboardReason));

    return PerformAttach(textEditor, attachOptions, textConfig, inputMethodProxy);
}

void ClearInputMethodProxy(void)
{
    std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
    if (g_inputMethodProxy != nullptr) {
        IMSA_HILOGI("g_inputMethodProxy is detached");
        g_inputMethodProxy->attached = false;
    }
}

void DestroyTextEditorProxy(InputMethod_TextEditorProxy *textEditor)
{
    std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
    if (g_inputMethodProxy != nullptr && g_inputMethodProxy->textEditor == textEditor) {
        if (g_inputMethodProxy->attached) {
            IMSA_HILOGW("TextEditorProxy destroyed before detach. Call OH_InputMethodController_Detach first.");
        }
        g_inputMethodProxy->textEditor = nullptr;
        g_inputMethodProxy->attached = false;
    }
    TextEditorProxyManager::GetInstance().Unregister(textEditor);
}

InputMethod_ErrorCode OH_InputMethodController_Detach(InputMethod_InputMethodProxy *inputMethodProxy)
{
    NativeSessionGuard sessionGuard;
    if (!sessionGuard.IsAcquired()) {
        IMSA_HILOGE("Concurrent or reentrant C session operation rejected; wait for the current operation to finish.");
        return IME_ERR_IMCLIENT;
    }
    if (inputMethodProxy == nullptr) {
        IMSA_HILOGE("inputMethodProxy is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    {
        std::lock_guard<std::mutex> guard(g_textEditorProxyMapMutex);
        if (g_inputMethodProxy == nullptr) {
            IMSA_HILOGE("g_inputMethodProxy is nullptr");
            return IME_ERR_DETACHED;
        }

        if (g_inputMethodProxy != inputMethodProxy) {
            IMSA_HILOGE("g_inputMethodProxy is not equal to inputMethodProxy");
            return IME_ERR_PARAMCHECK;
        }

        IMSA_HILOGI("detach g_inputMethodProxy");
        g_inputMethodProxy->listener = nullptr;
        delete g_inputMethodProxy;
        g_inputMethodProxy = nullptr;
    }
    auto instance  = InputMethodController::GetInstance();
    if (instance == nullptr) {
        IMSA_HILOGE("instance is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    return ErrorCodeConvert(instance->Close());
}

static bool AllocateString(const std::string &src, char **dst, uint32_t *len)
{
    uint32_t required = static_cast<uint32_t>(src.size()) + 1; // include null terminator
    *dst = static_cast<char *>(malloc(required));
    if (*dst == nullptr) {
        IMSA_HILOGE("malloc failed, required=%{public}u", required);
        return false;
    }
    errno_t ret = memcpy_s(*dst, required, src.c_str(), required);
    if (ret != EOK) {
        IMSA_HILOGE("memcpy_s failed, ret=%{public}d", ret);
        free(*dst);
        *dst = nullptr;
        return false;
    }
    *len = required;
    return true;
}
 
InputMethod_ErrorCode OH_InputMethod_InputMethodController_GetCurrentInputMethod(
    char **bundleName, uint32_t *bundleNameLength, char **abilityName, uint32_t *abilityNameLength)
{
    if (bundleName == nullptr || bundleNameLength == nullptr ||
        abilityName == nullptr || abilityNameLength == nullptr) {
        IMSA_HILOGE("parameter is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    *bundleName = nullptr;
    *bundleNameLength = 0;
    *abilityName = nullptr;
    *abilityNameLength = 0;
    auto instance = InputMethodController::GetInstance();
    if (instance == nullptr) {
        IMSA_HILOGE("InputMethodController is nullptr");
        return IME_ERR_NULL_POINTER;
    }
    auto property = instance->GetCurrentInputMethod();
    if (property == nullptr) {
        IMSA_HILOGE("property is nullptr");
        return ErrorCodeConvert(ErrorCode::ERROR_IMSA_NULLPTR);
    }
    bool nameOk = AllocateString(property->name, bundleName, bundleNameLength);
    bool idOk = AllocateString(property->id, abilityName, abilityNameLength);
    if (!nameOk || !idOk) {
        IMSA_HILOGE("allocate string failed");
        if (*bundleName != nullptr) {
            free(*bundleName);
            *bundleName = nullptr;
            *bundleNameLength = 0;
        }
        if (*abilityName != nullptr) {
            free(*abilityName);
            *abilityName = nullptr;
            *abilityNameLength = 0;
        }
        return ErrorCodeConvert(ErrorCode::ERROR_IMSA_MALLOC_FAILED);
    }
    return IME_ERR_OK;
}
#ifdef __cplusplus
}
#endif /* __cplusplus */
