/*
 * Copyright (C) 2023-2024 Huawei Device Co., Ltd.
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

#include "input_method_panel.h"

#include <tuple>

#include "color_parser.h"
#include "display_info.h"
#include "dm_common.h"
#include "global.h"
#include "input_method_ability.h"
#include "input_method_ability_utils.h"
#include "inputmethod_trace.h"
#include "scene_board_judgement.h"
#include "sys_cfg_parser.h"
#include "ui/rs_surface_node.h"
#include "ui/rs_ui_context.h"
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
#include "histogram_plugin_macros.h"
#endif

namespace OHOS {
namespace MiscServices {
using WMError = OHOS::Rosen::WMError;
using WindowGravity = OHOS::Rosen::WindowGravity;
using WindowState = OHOS::Rosen::WindowState;
using namespace Rosen;
constexpr float FIXED_SOFT_KEYBOARD_PANEL_RATIO = 0.7;
constexpr float NON_FIXED_SOFT_KEYBOARD_PANEL_RATIO = 1;
constexpr int32_t FIXED_PANEL_POS_X = 0;
constexpr int32_t ORIGIN_POS_X = 0;
constexpr int32_t ORIGIN_POS_Y = 0;
constexpr int32_t DEFAULT_AVOID_HEIGHT = -1;
std::atomic<uint32_t> InputMethodPanel::sequenceId_ { 0 };
constexpr int32_t MAXWAITTIME = 30;
constexpr int32_t WAITTIME = 10;
InputMethodPanel::~InputMethodPanel() = default;
constexpr float GRADIENT_HEIGHT_RATIO = 0.15;
constexpr uint64_t MAIN_DISPLAY_ID = 0;
constexpr uint64_t WAIT_IMF_ADJUST = 1000;

int32_t InputMethodPanel::CreatePanel(
    const std::shared_ptr<AbilityRuntime::Context> &context, const PanelInfo &panelInfo)
{
    std::unique_lock<std::mutex> lifecycleLock(lifecycleMutex_, std::try_to_lock);
    if (!lifecycleLock.owns_lock()) {
        IMSA_HILOGE("Panel creation or destruction is already in progress.");
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    IMSA_HILOGD(
        "start, type/flag: %{public}d/%{public}d.", static_cast<int32_t>(panelType_), static_cast<int32_t>(panelFlag_));
    panelType_ = panelInfo.panelType;
    panelFlag_ = panelInfo.panelFlag;
    winOption_ = new (std::nothrow) OHOS::Rosen::WindowOption();
    if (winOption_ == nullptr) {
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (panelInfo.panelType == PanelType::STATUS_BAR) {
        winOption_->SetWindowType(OHOS::Rosen::WindowType::WINDOW_TYPE_INPUT_METHOD_STATUS_BAR);
    } else {
        winOption_->SetWindowType(OHOS::Rosen::WindowType::WINDOW_TYPE_INPUT_METHOD_FLOAT);
    }
    WMError wmError = WMError::WM_OK;
    window_ = OHOS::Rosen::Window::Create(GeneratePanelName(), winOption_, context, wmError);
    if (wmError == WMError::WM_ERROR_INVALID_PERMISSION || wmError == WMError::WM_ERROR_NOT_SYSTEM_APP) {
        IMSA_HILOGE("create window failed, permission denied, %{public}d!", wmError);
        return ErrorCode::ERROR_NOT_IME;
    }
    if (window_ == nullptr || wmError != WMError::WM_OK) {
        IMSA_HILOGE("create window failed: %{public}d!", wmError);
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    if (SetPanelProperties() != ErrorCode::NO_ERROR) {
        wmError = window_->Destroy();
        IMSA_HILOGI("destroy window end, wmError is %{public}d.", wmError);
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    panelDestroyed_ = false;
    windowId_ = window_->GetWindowId();
    IMSA_HILOGI("success, type/flag/windowId: %{public}d/%{public}d/%{public}u.", static_cast<int32_t>(panelType_),
        static_cast<int32_t>(panelFlag_), windowId_);
    if (panelInfo.panelType == SOFT_KEYBOARD) {
        isScbEnable_ = Rosen::SceneBoardJudgement::IsSceneBoardEnabled();
        if (isScbEnable_) {
            RegisterVisibilityChangeListener();
            RegisterKeyboardPanelInfoChangeListener();
        }
    }
    return ErrorCode::NO_ERROR;
}

std::string InputMethodPanel::GeneratePanelName()
{
    uint32_t sequenceId = GenerateSequenceId();
    std::string windowName = panelType_ == SOFT_KEYBOARD ? "softKeyboard" + std::to_string(sequenceId) :
                                                           "statusBar" + std::to_string(sequenceId);
    IMSA_HILOGD("InputMethodPanel, windowName: %{public}s.", windowName.c_str());
    return windowName;
}

int32_t InputMethodPanel::FullScreenPrepare(Rosen::KeyboardLayoutParams &param, const ImmersiveEffect &effect)
{
    ChangeY changeY = { .portrait = 0, .landscape = 0 };
    SetChangeY(changeY);
    if (param.portraitAvoidHeight_ < 0 || param.landscapeAvoidHeight_ < 0 || param.PortraitPanelRect_.posY_  < 0 ||
        param.LandscapePanelRect_.posY_ < 0) {
        IMSA_HILOGE("invalid portraitAvoidHeight_:%{public}d, landscapeAvoidHeight_:%{public}d, portraitPosY_:\
            %{public}d, landscapePosY_:%{public}d", param.portraitAvoidHeight_, param.landscapeAvoidHeight_,
            param.PortraitPanelRect_.posY_, param.LandscapePanelRect_.posY_);
        return ErrorCode::ERROR_INVALID_RANGE;
    }

    // calculate changeY
    uint32_t avoidHeightTmp = static_cast<uint32_t>(param.portraitAvoidHeight_) + effect.gradientHeight;
    if (param.PortraitPanelRect_.height_ < avoidHeightTmp) {
        changeY.portrait = avoidHeightTmp - param.PortraitPanelRect_.height_;
        param.PortraitPanelRect_.height_ = avoidHeightTmp;
        param.PortraitPanelRect_.posY_ = static_cast<int32_t>(SafeSubtract(
            static_cast<uint32_t>(param.PortraitPanelRect_.posY_), changeY.portrait));
    }
    avoidHeightTmp = static_cast<uint32_t>(param.landscapeAvoidHeight_) + effect.gradientHeight;
    if (param.LandscapePanelRect_.height_ < avoidHeightTmp) {
        changeY.landscape = avoidHeightTmp - param.LandscapePanelRect_.height_;
        param.LandscapePanelRect_.height_ = avoidHeightTmp;
        param.LandscapePanelRect_.posY_ = static_cast<int32_t>(SafeSubtract(
            static_cast<uint32_t>(param.LandscapePanelRect_.posY_), changeY.landscape));
    }
    SetChangeY(changeY);

    // calculate avoid height
    auto gradientHeightTemp = static_cast<int32_t>(effect.gradientHeight);
    if (param.landscapeAvoidHeight_ > INT32_MAX - gradientHeightTemp) {
        IMSA_HILOGE("landscapeAvoidHeight_ overflow detected.");
        return ErrorCode::ERROR_INVALID_RANGE;
    }
    param.landscapeAvoidHeight_ += gradientHeightTemp;
    if (param.portraitAvoidHeight_ > INT32_MAX - gradientHeightTemp) {
        IMSA_HILOGE("portraitAvoidHeight_ overflow detected.");
        return ErrorCode::ERROR_INVALID_RANGE;
    }
    param.portraitAvoidHeight_ += gradientHeightTemp;
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::NormalImePrepare(Rosen::KeyboardLayoutParams &param, const ImmersiveEffect &effect)
{
    if (param.PortraitPanelRect_.posY_ < 0 || param.LandscapePanelRect_.posY_ < 0) {
        IMSA_HILOGE("invalid portraitPosY_:%{public}d, landscapePosY_:%{public}d", param.PortraitPanelRect_.posY_,
            param.LandscapePanelRect_.posY_);
        return ErrorCode::ERROR_INVALID_RANGE;
    }
    uint32_t portraitHeight = param.PortraitPanelRect_.height_ + effect.gradientHeight;
    uint32_t landscapeHeight = param.LandscapePanelRect_.height_ + effect.gradientHeight;

    param.PortraitPanelRect_.height_ = portraitHeight;
    param.LandscapePanelRect_.height_ = landscapeHeight;
    param.LandscapePanelRect_.posY_ = static_cast<int32_t>(SafeSubtract(
        static_cast<uint32_t>(param.LandscapePanelRect_.posY_), effect.gradientHeight));
    param.PortraitPanelRect_.posY_ = static_cast<int32_t>(SafeSubtract(
        static_cast<uint32_t>(param.PortraitPanelRect_.posY_), effect.gradientHeight));

    SetChangeY({ .portrait = effect.gradientHeight, .landscape = effect.gradientHeight });
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::PrepareAdjustLayout(Rosen::KeyboardLayoutParams &param, const ImmersiveEffect &effect)
{
    int32_t ret = ErrorCode::NO_ERROR;
    // full screen keyboard
    if (param.landscapeAvoidHeight_ != DEFAULT_AVOID_HEIGHT && param.portraitAvoidHeight_ != DEFAULT_AVOID_HEIGHT) {
        ret = FullScreenPrepare(param, effect);
    } else {
        ret = NormalImePrepare(param, effect);
    }
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("prepare failed!");
        return ret;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::AdjustLayout(const Rosen::KeyboardLayoutParams &param, bool isColdStartRequest)
{
    return AdjustLayout(param, LoadImmersiveEffect(), isColdStartRequest);
}

int32_t InputMethodPanel::AdjustLayout(const Rosen::KeyboardLayoutParams &param, const ImmersiveEffect &effect,
    bool isColdStartRequest)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is nullptr!");
        return ErrorCode::ERROR_NULL_POINTER;
    }

    Rosen::KeyboardLayoutParams paramTmp = param;
    if (effect.gradientHeight != 0) {
        IMSA_HILOGI("gradientHeight:%{public}u is not zero, need adjust layout.", effect.gradientHeight);
        auto ret = PrepareAdjustLayout(paramTmp, effect);
        if (ret != ErrorCode::NO_ERROR) {
            return ret;
        }
    } else {
        SetChangeY({ 0, 0 });
    }
    // The actual system panel height includes the gradient height, which may not be consistent with the cached value.
    {
        std::lock_guard<std::mutex> lock(adjustLayoutMutex_);
        auto lastTime = adjustLayoutTime_;
        if (isColdStartRequest) {
            hasImfAdjust_ = true;
            if (hasJsAdjust_.exchange(false)) {
                return ErrorCode::NO_ERROR;
            }
        } else {
            hasJsAdjust_ = true;
            if (hasImfAdjust_.exchange(false) &&
                adjustLayoutTime_ - lastTime < std::chrono::milliseconds(1)) {
                usleep(WAIT_IMF_ADJUST);
            }
        }
        adjustLayoutTime_ = std::chrono::steady_clock::now();
    }
    auto ret = ExecuteAdjustLayout(param);
    if (ret != ErrorCode::NO_ERROR) {
        return ret;
    }
    if (paramTmp.gravity_ == WindowGravity::WINDOW_GRAVITY_BOTTOM) {
        SetWindowShadow({ 0, "", 0, 0 });
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ExecuteAdjustLayout(const Rosen::KeyboardLayoutParams &param)
{
    if (!isScbEnable_) {
        auto ret = AdjustLayoutWithoutScb(param);
        if (ret != ErrorCode::NO_ERROR) {
            IMSA_HILOGE("AdjustLayoutWithoutScb failed, ret is %{public}d!", ret);
            return ErrorCode::ERROR_WINDOW_MANAGER;
        }
    } else {
        InputMethodSyncTrace tracer("InputMethodPanel_AdjustKeyboardLayout");
        auto wmRet = window_->AdjustKeyboardLayout(param);
        if (wmRet != WMError::WM_OK) {
            IMSA_HILOGE("AdjustKeyboardLayout failed, wmError is %{public}d!", wmRet);
            return ErrorCode::ERROR_WINDOW_MANAGER;
        }
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::AdjustLayoutWithoutScb(const Rosen::KeyboardLayoutParams &param)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is nullptr!");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    isPortrait_ = IsDisplayPortrait();
    auto rect = isPortrait_ ? param.PortraitKeyboardRect_ : param.LandscapeKeyboardRect_;
    IMSA_HILOGI("isPortrait: %{public}d, rect[%{public}d, %{public}d, %{public}u, %{public}u]", isPortrait_, rect.posX_,
        rect.posY_, rect.width_, rect.height_);
    auto wmError = window_->SetWindowGravity(param.gravity_, invalidGravityPercent);
    if (wmError != WMError::WM_OK) {
        IMSA_HILOGE("SetWindowGravity failed, wmError is %{public}d!", wmError);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    wmError = window_->Resize(rect.width_, rect.height_);
    if (wmError != WMError::WM_OK) {
        IMSA_HILOGE("Resize failed, wmError: %{public}d", wmError);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    wmError = window_->MoveTo(rect.posX_, rect.posY_);
    if (wmError != WMError::WM_OK) {
        IMSA_HILOGE("MoveTo failed, wmError: %{public}d", wmError);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    hasAdjustWithoutScb_ = true;
    std::lock_guard<std::mutex> lock(keyboardSizeLock_);
    keyboardSize_ = { rect.width_, rect.height_ };
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetPanelProperties()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is nullptr!");
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    WindowGravity gravity = WindowGravity::WINDOW_GRAVITY_FLOAT;
    if (panelType_ == SOFT_KEYBOARD && panelFlag_ == FLG_FIXED) {
        gravity = WindowGravity::WINDOW_GRAVITY_BOTTOM;
    } else if (panelType_ == SOFT_KEYBOARD && panelFlag_ == FLG_FLOATING) {
        auto surfaceNode = window_->GetSurfaceNode();
        if (surfaceNode == nullptr) {
            IMSA_HILOGE("surfaceNode is nullptr!");
            return ErrorCode::ERROR_OPERATE_PANEL;
        }
        surfaceNode->SetFrameGravity(Rosen::Gravity::TOP_LEFT);
        if (auto rsUIContext = surfaceNode->GetRSUIContext()) {
            rsUIContext->GetRSTransaction()->FlushImplicitTransaction();
        } else {
            IMSA_HILOGE("SetPanelProperties rsUIContext is nullptr!");
        }
    } else if (panelType_ == STATUS_BAR) {
        auto surfaceNo = window_->GetSurfaceNode();
        if (surfaceNo == nullptr) {
            IMSA_HILOGE("surfaceNo is nullptr!");
            return ErrorCode::ERROR_OPERATE_PANEL;
        }
        surfaceNo->SetFrameGravity(Rosen::Gravity::TOP_LEFT);
        if (auto rsUIContext = surfaceNo->GetRSUIContext()) {
            rsUIContext->GetRSTransaction()->FlushImplicitTransaction();
        } else {
            IMSA_HILOGE("SetPanelProperties rsUIContext is nullptr!");
        }
        return ErrorCode::NO_ERROR;
    }
    if (!isScbEnable_) {
        WMError wmError = window_->SetWindowGravity(gravity, invalidGravityPercent);
        if (wmError != WMError::WM_OK) {
            IMSA_HILOGE("failed to set window gravity, wmError is %{public}d, start destroy window!", wmError);
            return ErrorCode::ERROR_OPERATE_PANEL;
        }
        return ErrorCode::NO_ERROR;
    }
    auto params = GetKeyboardLayoutParams();
    params.gravity_ = gravity;
    auto ret = AdjustLayout(params, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("SetWindowGravity failed, ret is %{public}d, start destroy window!", ret);
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    SetKeyboardLayoutParams(params);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::DestroyPanel()
{
    // Keep the legacy best-effort result; managed panels use the status path before retiring their registration.
    auto ret = DestroyPanelWithStatus();
    return ret == ErrorCode::ERROR_WINDOW_MANAGER ? ErrorCode::NO_ERROR : ret;
}

int32_t InputMethodPanel::DestroyPanelWithStatus()
{
    std::unique_lock<std::mutex> lifecycleLock(lifecycleMutex_, std::try_to_lock);
    if (!lifecycleLock.owns_lock()) {
        IMSA_HILOGE("Another panel lifecycle operation is in progress; retry after it completes.");
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    if (panelDestroyed_.load()) {
        IMSA_HILOGW("Panel window %{public}u is already destroyed; skip repeated destruction. "
                    "Create a new panel before using window operations.",
            windowId_);
        return ErrorCode::NO_ERROR;
    }
    auto ret = HidePanel();
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("InputMethodPanel, hide panel failed, ret: %{public}d!", ret);
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (panelType_ == SOFT_KEYBOARD) {
        UnregisterKeyboardPanelInfoChangeListener();
        UnregisterVisibilityChangeListener();
    }
    auto result = window_->Destroy();
    IMSA_HILOGI("destroy ret: %{public}d.", result);
    if (result != WMError::WM_OK) {
        IMSA_HILOGE(
            "Window %{public}u destruction failed: %{public}d; panel is not retired. Check WMS before retrying.",
            windowId_, result);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    panelDestroyed_ = true;
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetResizeParams(
    Rosen::Rect &portrait, Rosen::Rect &landscape, uint32_t width, uint32_t height)
{
    LayoutParams currParams;
    DisplaySize displaySize;
    auto ret = GetDisplaySize(displaySize);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetDisplaySize ret: %{public}d!", ret);
        return ret;
    }

    if (displaySize.portrait.height == displaySize.portrait.width) {
        portrait.height_ = height;
        portrait.width_ = width;
        landscape.height_ = height;
        landscape.width_ = width;
        IMSA_HILOGI("isScreenEqual now, update screen equal size.");
        return ErrorCode::NO_ERROR;
    }

    if (IsDisplayUnfolded()) {
        std::lock_guard<std::mutex> lock(unfoldResizeParamMutex_);
        IMSA_HILOGI("foldable device without fold state.");
        if (!isInEnhancedAdjust_.load()) {
            RectifyResizeParams(resizePanelUnfoldParams_, displaySize);
        }
        currParams = resizePanelUnfoldParams_;
    } else {
        std::lock_guard<std::mutex> lock(foldResizeParamMutex_);
        IMSA_HILOGI("foldable device with fold state or non-foldable device.");
        if (!isInEnhancedAdjust_.load()) {
            RectifyResizeParams(resizePanelFoldParams_, displaySize);
        }
        currParams = resizePanelFoldParams_;
    }

    UpdateRectParams(portrait, landscape, width, height, currParams);
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::RectifyResizeParams(LayoutParams &params, const DisplaySize &displaySize)
{
    params.portraitRect.height_ =
        std::min(static_cast<float>(displaySize.portrait.height) * FIXED_SOFT_KEYBOARD_PANEL_RATIO,
            static_cast<float>(params.portraitRect.height_));
    params.landscapeRect.height_ =
        std::min(static_cast<float>(displaySize.landscape.height) * FIXED_SOFT_KEYBOARD_PANEL_RATIO,
            static_cast<float>(params.landscapeRect.height_));
    params.portraitRect.width_ =
        std::min(displaySize.portrait.width, params.portraitRect.width_);
    params.landscapeRect.width_ =
        std::min(displaySize.landscape.width, params.landscapeRect.width_);
}

void InputMethodPanel::UpdateRectParams(
    Rosen::Rect &portrait, Rosen::Rect &landscape, uint32_t width, uint32_t height, const LayoutParams &currParams)
{
    if (IsDisplayPortrait()) {
        landscape.height_ = currParams.landscapeRect.height_;
        landscape.width_ = currParams.landscapeRect.width_;
        portrait.height_ = height;
        portrait.width_ = width;
        IMSA_HILOGI("isPortrait now, update portrait size.");
    } else {
        portrait.height_ = currParams.portraitRect.height_;
        portrait.width_ = currParams.portraitRect.width_;
        landscape.height_ = height;
        landscape.width_ = width;
        IMSA_HILOGI("isLandscapeRect now, update landscape size.");
    }
}

void InputMethodPanel::UpdateResizeParams()
{
    auto layoutParams = GetKeyboardLayoutParams();
    if (IsDisplayUnfolded()) {
        std::lock_guard<std::mutex> lock(unfoldResizeParamMutex_);
        IMSA_HILOGI("foldable device without fold state.");
        resizePanelUnfoldParams_ = { layoutParams.LandscapeKeyboardRect_, layoutParams.PortraitKeyboardRect_ };
    } else {
        std::lock_guard<std::mutex> lock(foldResizeParamMutex_);
        IMSA_HILOGI("foldable device in fold state or non-foldable device.");
        resizePanelFoldParams_ = { layoutParams.LandscapeKeyboardRect_, layoutParams.PortraitKeyboardRect_ };
    }
}

int32_t InputMethodPanel::ResizeEnhancedPanel(uint32_t width, uint32_t height)
{
    auto layoutParam = GetEnhancedLayoutParams();
    auto ret = GetResizeParams(layoutParam.portrait.rect, layoutParam.landscape.rect, width, height);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetResizeParams, ret: %{public}d!", ret);
        return ret;
    }
    auto hotAreas = GetHotAreas();
    ret = AdjustPanelRect(panelFlag_, layoutParam, hotAreas, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to AdjustPanelRect, ret: %{public}d!", ret);
        return ret;
    }
    std::lock_guard<std::mutex> lock(keyboardSizeLock_);
    keyboardSize_ = { width, height };
    IMSA_HILOGI("success, width/height: %{public}u/%{public}u.", width, height);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ResizeWithoutAdjust(uint32_t width, uint32_t height)
{
    if (!IsSizeValid(width, height)) {
        IMSA_HILOGE(
            "Invalid panel size: %{public}u/%{public}u; check display bounds and panel type/flag.", width, height);
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    auto ret = window_->Resize(width, height);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("failed to resize, ret: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    std::lock_guard<std::mutex> lock(keyboardSizeLock_);
    keyboardSize_ = { width, height };
    IMSA_HILOGI("success, width/height: %{public}u/%{public}u.", width, height);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ResizePanel(uint32_t width, uint32_t height)
{
    if (!IsSizeValid(width, height)) {
        IMSA_HILOGE("size is invalid!");
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    auto currentParams = GetEnhancedLayoutParams();
    LayoutParams targetParams = { .landscapeRect = currentParams.landscape.rect,
        .portraitRect = currentParams.portrait.rect };
    auto ret = GetResizeParams(targetParams.portraitRect, targetParams.landscapeRect, width, height);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetResizeParams, ret: %{public}d!", ret);
        return ret;
    }
    ret = AdjustPanelRect(panelFlag_, targetParams, true, true, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to resize, ret: %{public}d!", ret);
        return ret;
    }
    std::lock_guard<std::mutex> lock(keyboardSizeLock_);
    keyboardSize_ = { width, height };
    IMSA_HILOGI("success, width/height: %{public}u/%{public}u.", width, height);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::Resize(uint32_t width, uint32_t height)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.resize", 1);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before resizing it.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (panelType_ == PanelType::SOFT_KEYBOARD && panelFlag_ == PanelFlag::FLG_DETACHED) {
        DisplaySize displaySize;
        if (GetDisplaySize(displaySize) == ErrorCode::NO_ERROR) {
            width = static_cast<uint32_t>(displaySize.portrait.width);
            IMSA_HILOGI("FLG_DETACHED resize width overridden to displayWidth: %{public}u.", width);
        }
    }
    int32_t ret = ErrorCode::NO_ERROR;
    if (!isScbEnable_ || window_->GetType() != WindowType::WINDOW_TYPE_INPUT_METHOD_FLOAT) {
        ret = ResizeWithoutAdjust(width, height);
        return ret;
    }
    if (isInEnhancedAdjust_.load()) {
        ret = ResizeEnhancedPanel(width, height);
    } else {
        ret = ResizePanel(width, height);
    }
    return ret;
}

int32_t InputMethodPanel::MovePanelRect(int32_t x, int32_t y)
{
    auto currentParams = GetEnhancedLayoutParams();
    LayoutParams params = { currentParams.landscape.rect, currentParams.portrait.rect };
    if (IsDisplayPortrait()) {
        params.portraitRect.posX_ = x;
        params.portraitRect.posY_ = y;
        IMSA_HILOGI("isPortrait now, updata portrait size.");
    } else {
        params.landscapeRect.posX_ = x;
        params.landscapeRect.posY_ = y;
        IMSA_HILOGI("isLandscapeRect now, updata landscape size.");
    }
    auto ret = AdjustPanelRect(panelFlag_, params, false, true, false);
    IMSA_HILOGI("x/y: %{public}d/%{public}d, ret = %{public}d", x, y, ret);
    return ret;
}

int32_t InputMethodPanel::MoveEnhancedPanelRect(int32_t x, int32_t y)
{
    auto params = GetEnhancedLayoutParams();
    if (IsDisplayPortrait()) {
        params.portrait.rect.posX_ = x;
        params.portrait.rect.posY_ = y;
    } else {
        params.landscape.rect.posX_ = x;
        params.landscape.rect.posY_ = y;
    }
    auto hotAreas = GetHotAreas();
    auto ret = AdjustPanelRect(panelFlag_, params, hotAreas, false);
    IMSA_HILOGI("x/y: %{public}d/%{public}d, ret = %{public}d", x, y, ret);
    return ret;
}

int32_t InputMethodPanel::MoveTo(int32_t x, int32_t y)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before moving it.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (panelType_ == SOFT_KEYBOARD && panelFlag_ == FLG_FIXED) {
        IMSA_HILOGE("FLG_FIXED panel can not moveTo!");
        return ErrorCode::NO_ERROR;
    }
    if (panelType_ == SOFT_KEYBOARD && panelFlag_ == FLG_DETACHED) {
        IMSA_HILOGI("FLG_DETACHED panel moveTo ignores x, only y takes effect");
        x = 0;
    }
    if (!isScbEnable_ || window_->GetType() != WindowType::WINDOW_TYPE_INPUT_METHOD_FLOAT) {
        auto ret = window_->MoveTo(x, y);
        IMSA_HILOGI("x/y: %{public}d/%{public}d, ret = %{public}d", x, y, ret);
        if (ret == WMError::WM_ERROR_INVALID_PARAM) {
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
        return ret == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
    } else if (isInEnhancedAdjust_.load()) {
        return MoveEnhancedPanelRect(x, y);
    } else {
        return MovePanelRect(x, y);
    }
}

int32_t InputMethodPanel::StartMoving()
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.startMoving", 1);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_IME;
    }
    if (panelType_ == PanelType::SOFT_KEYBOARD &&
        !(panelFlag_ == FLG_FLOATING || panelFlag_ == FLG_CANDIDATE_COLUMN ||
            panelFlag_ == FLG_DETACHED)) {
        IMSA_HILOGE("invalid panel flag: %{public}d", panelFlag_);
        return ErrorCode::ERROR_INVALID_PANEL_FLAG;
    }
    auto ret = window_->StartMoveWindow();
    if (ret == WmErrorCode::WM_ERROR_DEVICE_NOT_SUPPORT) {
        IMSA_HILOGE("window manager service not support error ret = %{public}d.", ret);
        return ErrorCode::ERROR_DEVICE_UNSUPPORTED;
    }
    if (ret != WmErrorCode::WM_OK) {
        IMSA_HILOGE("window manager service error ret = %{public}d.", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    IMSA_HILOGI("StartMoving  success!");
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetDisplayId(uint64_t &displayId)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_IME;
    }
    displayId = window_->GetDisplayId();
    if (displayId == Rosen::DISPLAY_ID_INVALID) {
        IMSA_HILOGE("display id invalid!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    IMSA_HILOGD("GetDisplayId success dispalyId = %{public}" PRIu64 "", displayId);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::AdjustKeyboard()
{
    isAdjustInfoInitialized_.store(false);
    int32_t ret = 0;
    auto params = GetEnhancedLayoutParams();
    if (isInEnhancedAdjust_.load()) {
        DisplaySize displaySize;
        ret = GetDisplaySize(displaySize);
        if (ret != ErrorCode::NO_ERROR) {
            IMSA_HILOGE("failed to GetDisplaySize ret: %{public}d!", ret);
            return ret;
        }
        if (displaySize.portrait.height < params.portrait.avoidHeight ||
            displaySize.landscape.height < params.landscape.avoidHeight) {
            IMSA_HILOGE("failed to adjust keyboard, display height is less than avoidHeight!");
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
        auto hotAreas = GetHotAreas();
        ret = AdjustPanelRect(panelFlag_, params, hotAreas, false);
    } else {
        LayoutParams layoutParams = { params.landscape.rect, params.portrait.rect };
        ret = AdjustPanelRect(panelFlag_, layoutParams, true, true, false);
    }
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to adjust keyboard, ret: %{public}d!", ret);
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::AdjustPanelRect(const PanelFlag panelFlag, const LayoutParams &layoutParams,
    bool needUpdateRegion, bool needConfig, bool isColdStartRequest)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.adjustPanelRect", 1);
    HISTOGRAM_ENUMERATION("imekit.inputMethodEngine.panelFlag", panelFlag, PanelFlag::FLG_CANDIDATE_COLUMN);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    KeyboardLayoutParams resultParams;
    {
        std::lock_guard<std::mutex> lock(parseParamsMutex_);
        int32_t result = ParseParams(panelFlag, layoutParams, resultParams, needConfig);
        if (result != ErrorCode::NO_ERROR) {
            IMSA_HILOGE("failed to parse panel rect, result: %{public}d!", result);
            return result;
        }
        UpdateLayoutInfo(panelFlag, layoutParams, {}, resultParams, false);
        UpdateResizeParams();
    }
    auto ret = AdjustLayout(resultParams, isColdStartRequest);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("AdjustPanelRect error, err: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (needUpdateRegion) {
        UpdateHotAreas();
    }
    IMSA_HILOGI("success, type/flag: %{public}d/%{public}d.", static_cast<int32_t>(panelType_),
        static_cast<int32_t>(panelFlag_));
    IMSA_HILOGI("LandscapeKeyboardRect_:[%{public}s], PortraitKeyboardRect_:[%{public}s],"
        "LandscapePanelRect_:[%{public}s], PortraitPanelRect_:[%{public}s]",
        resultParams.LandscapeKeyboardRect_.ToString().c_str(), resultParams.PortraitKeyboardRect_.ToString().c_str(),
        resultParams.LandscapePanelRect_.ToString().c_str(), resultParams.PortraitPanelRect_.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

Rosen::KeyboardLayoutParams InputMethodPanel::ConvertToWMSParam(
    PanelFlag panelFlag, const EnhancedLayoutParams &layoutParams)
{
    Rosen::KeyboardLayoutParams wmsParams;
    if (panelFlag == PanelFlag::FLG_FIXED) {
        wmsParams.gravity_ = WindowGravity::WINDOW_GRAVITY_BOTTOM;
    } else {
        wmsParams.gravity_ = WindowGravity::WINDOW_GRAVITY_FLOAT;
    }
    wmsParams.LandscapeKeyboardRect_ = layoutParams.landscape.rect;
    wmsParams.LandscapePanelRect_ = layoutParams.landscape.panelRect;
    wmsParams.PortraitKeyboardRect_ = layoutParams.portrait.rect;
    wmsParams.PortraitPanelRect_ = layoutParams.portrait.panelRect;
    wmsParams.portraitAvoidHeight_ = layoutParams.portrait.avoidHeight;
    wmsParams.landscapeAvoidHeight_ = layoutParams.landscape.avoidHeight;
    wmsParams.displayId_ = layoutParams.screenId;
    return wmsParams;
}

Rosen::KeyboardTouchHotAreas InputMethodPanel::ConvertToWMSHotArea(const HotAreas &hotAreas)
{
    return { .landscapeKeyboardHotAreas_ = hotAreas.landscape.keyboardHotArea,
        .portraitKeyboardHotAreas_ = hotAreas.portrait.keyboardHotArea,
        .landscapePanelHotAreas_ = hotAreas.landscape.panelHotArea,
        .portraitPanelHotAreas_ = hotAreas.portrait.panelHotArea,
        .displayId_ = hotAreas.screenId };
}

int32_t InputMethodPanel::IsEnhancedParamValid(PanelFlag panelFlag, EnhancedLayoutParams &params)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (panelType_ != PanelType::SOFT_KEYBOARD) {
        IMSA_HILOGE("not soft keyboard panel");
        return ErrorCode::ERROR_INVALID_PANEL_TYPE;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(panelFlag, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        return ret;
    }
    ret = ParseEnhancedParams(panelFlag, adjustInfo, params);
    if (ret != ErrorCode::NO_ERROR) {
        return ret;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetHotAreasOnAdjust(HotAreas hotAreas)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    auto wmsHotAreas = ConvertToWMSHotArea(hotAreas);
    auto result = window_->SetKeyboardTouchHotAreas(wmsHotAreas);
    if (result != WMError::WM_OK) {
        IMSA_HILOGE("SetKeyboardTouchHotAreas error, err: %{public}d!", result);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    SetHotAreas(hotAreas);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::AdjustPanelRect(PanelFlag panelFlag, EnhancedLayoutParams params, HotAreas hotAreas,
    bool isColdStartRequest)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.adjustFullScreen", 1);
    HISTOGRAM_ENUMERATION("imekit.inputMethodEngine.panelFlag", panelFlag, PanelFlag::FLG_CANDIDATE_COLUMN);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (panelType_ != PanelType::SOFT_KEYBOARD) {
        IMSA_HILOGE("not soft keyboard panel");
        return ErrorCode::ERROR_INVALID_PANEL_TYPE;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(panelFlag, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed ret: %{public}d", ret);
        return ret;
    }
    Rosen::KeyboardLayoutParams wmsParams;
    {
        std::lock_guard<std::mutex> lock(parseParamsMutex_);
        auto ret = ParseEnhancedParams(panelFlag, adjustInfo, params);
        if (ret != ErrorCode::NO_ERROR) {
            return ret;
        }
        wmsParams = ConvertToWMSParam(panelFlag, params);
        UpdateLayoutInfo(panelFlag, {}, params, wmsParams, true);
        UpdateResizeParams();
    }
    // adjust rect
    ret = AdjustLayout(wmsParams, isColdStartRequest);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("AdjustKeyboardLayout error, err: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    // set hot area
    CalculateHotAreas(params, wmsParams, adjustInfo, hotAreas);
    ret = SetHotAreasOnAdjust(hotAreas);
    if (ret != ErrorCode::NO_ERROR) {
        return ret;
    }
    IMSA_HILOGI("success, type/flag: %{public}d/%{public}d.", static_cast<int32_t>(panelType_),
        static_cast<int32_t>(panelFlag_));
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::UpdateLayoutInfo(PanelFlag panelFlag, const LayoutParams &params,
    const EnhancedLayoutParams &enhancedParams, const KeyboardLayoutParams &wmsParams, bool isEnhanced)
{
    SetKeyboardLayoutParams(wmsParams);
    if (isEnhanced) {
        SetEnhancedLayoutParams(enhancedParams);
    } else {
        EnhancedLayoutParams enhancedLayoutParams = { .isFullScreen = false,
            .portrait = { .rect = wmsParams.PortraitKeyboardRect_ },
            .landscape = { .rect = wmsParams.LandscapeKeyboardRect_ } };
        SetEnhancedLayoutParams(enhancedLayoutParams);
    }
    isInEnhancedAdjust_.store(isEnhanced);
    if (panelFlag_ != panelFlag || IsNeedNotify(panelFlag)) {
        InputMethodAbility::GetInstance().NotifyPanelStatus(true, panelFlag);
    }
    if (panelType_ == SOFT_KEYBOARD && panelFlag == FLG_CANDIDATE_COLUMN) {
        PanelStatusChangeToImc(InputWindowStatus::HIDE, { 0, 0, 0, 0 }, true);
    }
    UpdatePanelFlag(panelFlag);
}

int32_t InputMethodPanel::ParseEnhancedParams(
    PanelFlag panelFlag, const FullPanelAdjustInfo &adjustInfo, EnhancedLayoutParams &params)
{
    DisplaySize display;
    auto ret = GetDisplaySize(display);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetDisplaySize ret: %{public}d", ret);
        return ret;
    }
    params.screenId = display.screenId;
    ret = RectifyRect(params.isFullScreen, params.portrait, display.portrait, panelFlag, adjustInfo.portrait);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("RectifyRect portrait failed, ret: %{public}d", ret);
        return ret;
    }
    ret = RectifyRect(params.isFullScreen, params.landscape, display.landscape, panelFlag, adjustInfo.landscape);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("RectifyRect landscape failed, ret: %{public}d", ret);
        return ret;
    }
    ret = CalculateAvoidHeight(params.portrait, display.portrait, panelFlag, adjustInfo.portrait);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("CalculateAvoidHeight portrait failed, ret: %{public}d", ret);
        return ret;
    }
    ret = CalculateAvoidHeight(params.landscape, display.landscape, panelFlag, adjustInfo.landscape);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("CalculateAvoidHeight landscape failed, ret: %{public}d", ret);
        return ret;
    }
    IMSA_HILOGD("success, portrait: %{public}s, landscape: %{public}s", params.portrait.ToString().c_str(),
        params.landscape.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

bool InputMethodPanel::IsRectValid(const Rosen::Rect &rect, const WindowSize &displaySize)
{
    if (rect.posX_ < 0 || rect.posY_ < 0) {
        IMSA_HILOGE("posX_ and posY_ cannot be less than 0!");
        return false;
    }
    if (rect.width_ > INT32_MAX || rect.height_ > INT32_MAX) {
        IMSA_HILOGE("width or height over maximum!");
        return false;
    }
    if (rect.width_ > displaySize.width || rect.height_ > displaySize.height) {
        IMSA_HILOGE("invalid width or height, target: %{public}u/%{public}u, display: %{public}u/%{public}u",
            rect.width_, rect.height_, displaySize.width, displaySize.height);
        return false;
    }
    return true;
}

bool InputMethodPanel::IsRectValid(PanelFlag panelFlag, const Rosen::Rect &rect, const WindowSize &displaySize)
{
    if (rect.posX_ < 0 || rect.posY_ < 0) {
        IMSA_HILOGE("posX_ and posY_ cannot be less than 0!");
        return false;
    }
    return IsSizeValid(panelFlag, rect.width_, rect.height_, displaySize.width, displaySize.height);
}

int32_t InputMethodPanel::RectifyRect(bool isFullScreen, EnhancedLayoutParam &layoutParam,
    const WindowSize &displaySize, PanelFlag panelFlag, const PanelAdjustInfo &adjustInfo)
{
    if (isFullScreen) {
        layoutParam.rect = { ORIGIN_POS_X, ORIGIN_POS_Y, displaySize.width, displaySize.height };
        layoutParam.panelRect = layoutParam.rect;
        return ErrorCode::NO_ERROR;
    }
    if (panelFlag == PanelFlag::FLG_DETACHED) {
        layoutParam.rect.width_ = displaySize.width;
        layoutParam.rect.posX_ = ORIGIN_POS_X;
    }
    if (!IsRectValid(layoutParam.rect, displaySize)) {
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    layoutParam.rect.height_ = std::max(layoutParam.rect.height_, static_cast<uint32_t>(adjustInfo.bottom));
    if (panelFlag == PanelFlag::FLG_FIXED) {
        layoutParam.rect = { FIXED_PANEL_POS_X, static_cast<int32_t>(displaySize.height - layoutParam.rect.height_),
            displaySize.width, layoutParam.rect.height_ };
    }
    layoutParam.panelRect = layoutParam.rect;
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::CalculateAvoidHeight(EnhancedLayoutParam &layoutParam, const WindowSize &displaySize,
    PanelFlag panelFlag, const PanelAdjustInfo &adjustInfo)
{
    if (layoutParam.avoidY < 0 || layoutParam.avoidY > INT32_MAX) {
        IMSA_HILOGE("invalid avoidY");
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    if (static_cast<uint32_t>(layoutParam.avoidY) > layoutParam.rect.height_) {
        IMSA_HILOGE(
            "invalid avoidY %{public}d, keyboard height %{public}u", layoutParam.avoidY, layoutParam.rect.height_);
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    auto ratio = panelFlag == PanelFlag::FLG_FIXED ? FIXED_SOFT_KEYBOARD_PANEL_RATIO
                                                   : NON_FIXED_SOFT_KEYBOARD_PANEL_RATIO;
    uint32_t avoidHeight = layoutParam.rect.height_ -  static_cast<uint32_t>(layoutParam.avoidY);
    if (static_cast<float>(avoidHeight) > displaySize.height * ratio) {
        IMSA_HILOGE("invalid avoidY: %{public}d, avoidHeight: %{public}u, displayHeight: %{public}u",
            layoutParam.avoidY, avoidHeight, displaySize.height);
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    if (avoidHeight < static_cast<uint32_t>(adjustInfo.bottom)) {
        avoidHeight = adjustInfo.bottom;
        layoutParam.avoidY = static_cast<int32_t>(layoutParam.rect.height_) - static_cast<int32_t>(avoidHeight);
        IMSA_HILOGI("rectify avoidY to %{public}d", layoutParam.avoidY);
    }
    layoutParam.avoidHeight = avoidHeight;
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::UpdateHotAreas()
{
    auto hotAreas = GetHotAreas();
    if (!hotAreas.isSet) {
        IMSA_HILOGD("hot area is not customized, no need to update");
        return;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(panelFlag_, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed ret: %{public}d", ret);
        return;
    }
    auto changeY = GetChangeY();
    auto layoutParams = GetKeyboardLayoutParams();
    CalculateDefaultHotArea(layoutParams.LandscapeKeyboardRect_, layoutParams.LandscapePanelRect_,
        adjustInfo.landscape, hotAreas.landscape, changeY.landscape);
    CalculateDefaultHotArea(layoutParams.PortraitKeyboardRect_, layoutParams.PortraitPanelRect_, adjustInfo.portrait,
        hotAreas.portrait, changeY.portrait);
    hotAreas.screenId = layoutParams.displayId_; // 实际为 screenId
    auto wmsHotAreas = ConvertToWMSHotArea(hotAreas);
    WMError result = window_->SetKeyboardTouchHotAreas(wmsHotAreas);
    if (result != WMError::WM_OK) {
        IMSA_HILOGE("SetKeyboardTouchHotAreas error, err: %{public}d!", result);
        return;
    }
    SetHotAreas(hotAreas);
    IMSA_HILOGI("success, portrait: %{public}s, landscape: %{public}s",
        HotArea::ToString(hotAreas.portrait.keyboardHotArea).c_str(),
        HotArea::ToString(hotAreas.landscape.keyboardHotArea).c_str());
}

void InputMethodPanel::CalculateHotAreas(const EnhancedLayoutParams &enhancedParams,
    const Rosen::KeyboardLayoutParams &params, const FullPanelAdjustInfo &adjustInfo, HotAreas &hotAreas)
{
    auto changeY = GetChangeY();
    if (isInEnhancedAdjust_.load()) {
        hotAreas.screenId = enhancedParams.screenId;
        CalculateEnhancedHotArea(enhancedParams.portrait, adjustInfo.portrait, hotAreas.portrait, changeY.portrait);
        CalculateEnhancedHotArea(enhancedParams.landscape, adjustInfo.landscape, hotAreas.landscape, changeY.landscape);
    } else {
        hotAreas.screenId = params.displayId_;
        CalculateHotArea(params.PortraitKeyboardRect_, params.PortraitPanelRect_, adjustInfo.portrait,
            hotAreas.portrait, changeY.portrait);
        CalculateHotArea(params.LandscapeKeyboardRect_, params.LandscapePanelRect_, adjustInfo.landscape,
            hotAreas.landscape, changeY.landscape);
    }
    hotAreas.isSet = true;
    IMSA_HILOGD("portrait keyboard: %{public}s, panel: %{public}s",
        HotArea::ToString(hotAreas.portrait.keyboardHotArea).c_str(),
        HotArea::ToString(hotAreas.portrait.panelHotArea).c_str());
    IMSA_HILOGD("landscape keyboard: %{public}s, panel: %{public}s",
        HotArea::ToString(hotAreas.landscape.keyboardHotArea).c_str(),
        HotArea::ToString(hotAreas.landscape.panelHotArea).c_str());
}

void InputMethodPanel::CalculateHotArea(const Rosen::Rect &keyboard, const Rosen::Rect &panel,
    const PanelAdjustInfo &adjustInfo, HotArea &hotArea, uint32_t changeY)
{
    IMSA_HILOGI("changeY: %{public}u", changeY);
    // calculate keyboard hot area
    if (hotArea.keyboardHotArea.empty()) {
        hotArea.keyboardHotArea.push_back({ ORIGIN_POS_X, ORIGIN_POS_Y, keyboard.width_, keyboard.height_ });
    }
    std::vector<Rosen::Rect> availableAreas = { { { ORIGIN_POS_X, ORIGIN_POS_Y, keyboard.width_, keyboard.height_ } } };
    RectifyAreas(availableAreas, hotArea.keyboardHotArea);
    // calculate panel hot area
    Rosen::Rect left = { ORIGIN_POS_X, ORIGIN_POS_Y + static_cast<int32_t>(changeY),
        static_cast<uint32_t>(adjustInfo.left), panel.height_ };
    Rosen::Rect right = { .posX_ = static_cast<int32_t>(panel.width_) - adjustInfo.right,
        .posY_ = ORIGIN_POS_Y + static_cast<int32_t>(changeY),
        .width_ = static_cast<uint32_t>(adjustInfo.right),
        .height_ = panel.height_ };
    Rosen::Rect bottom = { .posX_ = ORIGIN_POS_X,
        .posY_ = static_cast<int32_t>(panel.height_ + changeY) - adjustInfo.bottom,
        .width_ = panel.width_,
        .height_ = static_cast<uint32_t>(adjustInfo.bottom) };
    hotArea.panelHotArea = { left, right, bottom };
}

void InputMethodPanel::CalculateEnhancedHotArea(
    const EnhancedLayoutParam &layout, const PanelAdjustInfo &adjustInfo, HotArea &hotArea, uint32_t changeY)
{
    IMSA_HILOGD("changeY: %{public}u", changeY);
    // calculate keyboard hot area
    if (hotArea.keyboardHotArea.empty()) {
        hotArea.keyboardHotArea.push_back({ ORIGIN_POS_X, ORIGIN_POS_Y, layout.rect.width_, layout.rect.height_ });
    }
    std::vector<Rosen::Rect> availableAreas;
    availableAreas.push_back({ ORIGIN_POS_X, ORIGIN_POS_Y, layout.rect.width_, static_cast<uint32_t>(layout.avoidY) });
    availableAreas.push_back({ .posX_ = adjustInfo.left,
        .posY_ = layout.avoidY,
        .width_ = SafeSubtract(layout.rect.width_, static_cast<uint32_t>(adjustInfo.left + adjustInfo.right)),
        .height_ = SafeSubtract(layout.avoidHeight, static_cast<uint32_t>(adjustInfo.bottom)) });
    RectifyAreas(availableAreas, hotArea.keyboardHotArea);
    // calculate panel hot area
    Rosen::Rect left = { ORIGIN_POS_X, layout.avoidY + static_cast<int32_t>(changeY),
        static_cast<uint32_t>(adjustInfo.left), layout.avoidHeight };
    Rosen::Rect right = { .posX_ = static_cast<int32_t>(layout.rect.width_) - adjustInfo.right,
        .posY_ = layout.avoidY + static_cast<int32_t>(changeY),
        .width_ = static_cast<uint32_t>(adjustInfo.right),
        .height_ = layout.avoidHeight };
    Rosen::Rect bottom = { .posX_ = ORIGIN_POS_X,
        .posY_ = static_cast<int32_t>(layout.rect.height_ + changeY) - adjustInfo.bottom,
        .width_ = layout.rect.width_,
        .height_ = static_cast<uint32_t>(adjustInfo.bottom) };
    hotArea.panelHotArea = { left, right, bottom };
}

void InputMethodPanel::CalculateDefaultHotArea(const Rosen::Rect &keyboard, const Rosen::Rect &panel,
    const PanelAdjustInfo &adjustInfo, HotArea &hotArea, uint32_t changeY)
{
    IMSA_HILOGI("changeY: %{public}u", changeY);
    // calculate keyboard hot area
    hotArea.keyboardHotArea.clear();
    hotArea.keyboardHotArea.push_back({ ORIGIN_POS_X, ORIGIN_POS_Y, keyboard.width_, keyboard.height_ });
    // calculate panel hot area
    Rosen::Rect left = { ORIGIN_POS_X, ORIGIN_POS_Y + static_cast<int32_t>(changeY),
        static_cast<uint32_t>(adjustInfo.left), panel.height_ };
    Rosen::Rect right = { .posX_ = static_cast<int32_t>(panel.width_) - adjustInfo.right,
        .posY_ = ORIGIN_POS_Y + static_cast<int32_t>(changeY),
        .width_ = static_cast<uint32_t>(adjustInfo.right),
        .height_ = panel.height_ };
    Rosen::Rect bottom = { .posX_ = ORIGIN_POS_X,
        .posY_ = static_cast<int32_t>(panel.height_ + changeY) - adjustInfo.bottom,
        .width_ = panel.width_,
        .height_ = static_cast<uint32_t>(adjustInfo.bottom) };
    hotArea.panelHotArea = { left, right, bottom };
}

void InputMethodPanel::RectifyAreas(const std::vector<Rosen::Rect> &availableAreas, std::vector<Rosen::Rect> &areas)
{
    std::vector<Rosen::Rect> validAreas;
    for (const auto &availableArea : availableAreas) {
        std::vector<Rosen::Rect> modifiedAreas;
        for (const auto &area : areas) {
            auto inter = GetRectIntersection(area, availableArea);
            if (inter.width_ != 0 && inter.height_ != 0) {
                modifiedAreas.push_back(inter);
            }
        }
        validAreas.insert(validAreas.end(), modifiedAreas.begin(), modifiedAreas.end());
    }
    areas = std::move(validAreas);
    // If no valid area, set the region size to 0.
    if (areas.empty()) {
        areas.push_back({ 0, 0, 0, 0 });
    }
}

Rosen::Rect InputMethodPanel::GetRectIntersection(Rosen::Rect a, Rosen::Rect b)
{
    int32_t left = std::max(a.posX_, b.posX_);
    int32_t right = std::min(a.posX_ + static_cast<int32_t>(a.width_), b.posX_ + static_cast<int32_t>(b.width_));
    int32_t top = std::max(a.posY_, b.posY_);
    int32_t bottom = std::min(a.posY_ + static_cast<int32_t>(a.height_), b.posY_ + static_cast<int32_t>(b.height_));
    if (left < right && top < bottom) {
        return { left, top, static_cast<uint32_t>(right - left), static_cast<uint32_t>(bottom - top) };
    } else {
        return { 0, 0, 0, 0 };
    }
}

uint32_t InputMethodPanel::SafeSubtract(uint32_t minuend, uint32_t subtrahend)
{
    if (minuend < subtrahend) {
        IMSA_HILOGE("subtrahend:%{public}u is larger than minuend:%{public}u", subtrahend, minuend);
        return 0;
    }
    return minuend - subtrahend;
}

int32_t InputMethodPanel::UpdateRegion(std::vector<Rosen::Rect> region)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.updateRegion", 1);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (panelType_ != PanelType::SOFT_KEYBOARD) {
        IMSA_HILOGE("not soft keyboard panel: %{public}d", panelType_);
        return ErrorCode::ERROR_INVALID_PANEL_TYPE;
    }
    if (panelFlag_ != PanelFlag::FLG_FIXED && panelFlag_ != PanelFlag::FLG_FLOATING &&
        panelFlag_ != PanelFlag::FLG_DETACHED) {
        IMSA_HILOGE("flag not fixed, floating or detached: %{public}d", panelFlag_);
        return ErrorCode::ERROR_INVALID_PANEL_FLAG;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(panelFlag_, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed ret: %{public}d", ret);
        return ret;
    }
    IMSA_HILOGD("region: %{public}s", HotArea::ToString(region).c_str());
    auto hotAreas = GetHotAreas();
    bool isPortrait = IsDisplayPortrait();
    if (isPortrait) {
        hotAreas.portrait.keyboardHotArea = region;
    } else {
        hotAreas.landscape.keyboardHotArea = region;
    }
    CalculateHotAreas(GetEnhancedLayoutParams(), GetKeyboardLayoutParams(), adjustInfo, hotAreas);
    auto wmsHotAreas = ConvertToWMSHotArea(hotAreas);
    WMError result = window_->SetKeyboardTouchHotAreas(wmsHotAreas);
    if (result != WMError::WM_OK) {
        IMSA_HILOGE("SetKeyboardTouchHotAreas error, err: %{public}d!", result);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    SetHotAreas(hotAreas);
    LogUpdateRegionResult(isPortrait, hotAreas, wmsHotAreas);
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::LogUpdateRegionResult(bool isPortrait, const HotAreas &hotAreas,
    const Rosen::KeyboardTouchHotAreas &wmsHotAreas)
{
    if (isPortrait) {
        IMSA_HILOGI("success, portrait: %{public}s, wmsHotAreas, portraitKeyboardHotAreas_: %{public}s, "
                    "portraitPanelHotAreas_:%{public}s", HotArea::ToString(hotAreas.portrait.keyboardHotArea).c_str(),
            HotArea::ToString(wmsHotAreas.portraitKeyboardHotAreas_).c_str(),
            HotArea::ToString(wmsHotAreas.portraitPanelHotAreas_).c_str());
    } else {
        IMSA_HILOGI("success, landscape: %{public}s, wmsHotAreas, landscapeKeyboardHotAreas_: %{public}s, "
                    "landscapePanelHotAreas_:%{public}s",
            HotArea::ToString(hotAreas.landscape.keyboardHotArea).c_str(),
            HotArea::ToString(wmsHotAreas.landscapeKeyboardHotAreas_).c_str(),
            HotArea::ToString(wmsHotAreas.landscapePanelHotAreas_).c_str());
    }
}

int32_t InputMethodPanel::InitAdjustInfo()
{
    std::lock_guard<std::mutex> initLk(adjustInfoInitLock_);
    auto curDisplayId = GetCurDisplayId();
    if (isAdjustInfoInitialized_.load() && adjustInfoDisplayId_ == curDisplayId) {
        return ErrorCode::NO_ERROR;
    }
    std::vector<SysPanelAdjust> configs;
    auto isSuccess = SysCfgParser::ParsePanelAdjust(configs);
    if (!isSuccess) {
        adjustInfoDisplayId_ = curDisplayId;
        isAdjustInfoInitialized_.store(true);
        parseAdjustSuccess_.store(false);
        return ErrorCode::NO_ERROR;
    }
    float densityDpi = 0;
    if (GetDensityDpi(densityDpi) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to get density dpi");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    std::lock_guard<std::mutex> lk(panelAdjustLock_);
    panelAdjust_.clear();
    for (const auto &config : configs) {
        PanelAdjustInfo info = {
            .top = static_cast<int32_t>(config.top * densityDpi),
            .left = static_cast<int32_t>(config.left * densityDpi),
            .right = static_cast<int32_t>(config.right * densityDpi),
            .bottom = static_cast<int32_t>(config.bottom * densityDpi) };
        panelAdjust_.insert({ config.style, info });
    }
    adjustInfoDisplayId_ = curDisplayId;
    isAdjustInfoInitialized_.store(true);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ParseParams(PanelFlag panelFlag, const LayoutParams &input, KeyboardLayoutParams &output,
    bool needConfig)
{
    // 1 - check parameters
    DisplaySize displaySize;
    int32_t ret = GetDisplaySize(displaySize);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetDisplaySize ret: %{public}d", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (!IsRectValid(panelFlag, input.portraitRect, displaySize.portrait)) {
        IMSA_HILOGE("invalid portrait rect!");
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    if (!IsRectValid(panelFlag, input.landscapeRect, displaySize.landscape)) {
        IMSA_HILOGE("invalid landscape rect!");
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }

    // 2 - calculate parameters
    FullPanelAdjustInfo adjustInfo;
    if (needConfig && IsNeedConfig()) {
        ret = GetAdjustInfo(panelFlag, adjustInfo);
        IMSA_HILOGD("GetAdjustInfo failed ret: %{public}d", ret);
    }
    EnhancedLayoutParams tempOutput;
    tempOutput.screenId = displaySize.screenId;
    ParseParam(panelFlag, adjustInfo.portrait, displaySize.portrait, input.portraitRect, tempOutput.portrait);
    ParseParam(panelFlag, adjustInfo.landscape, displaySize.landscape, input.landscapeRect, tempOutput.landscape);
    output = ConvertToWMSParam(panelFlag, tempOutput);
    output.portraitAvoidHeight_ = DEFAULT_AVOID_HEIGHT;
    output.landscapeAvoidHeight_ = DEFAULT_AVOID_HEIGHT;
    IMSA_HILOGD("success, portrait: %{public}s, landscape: %{public}s", tempOutput.portrait.ToString().c_str(),
        tempOutput.landscape.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::ParseParam(PanelFlag panelFlag, const PanelAdjustInfo &adjustInfo,
    const WindowSize &displaySize, const Rosen::Rect &inputRect, EnhancedLayoutParam &outputParam)
{
    Rosen::Rect panelRect{};
    Rosen::Rect keyboardRect{};
    if (panelFlag == PanelFlag::FLG_FIXED) {
        // fixed panel rect
        panelRect.width_ = displaySize.width;
        panelRect.height_ = inputRect.height_ + static_cast<uint32_t>(adjustInfo.top + adjustInfo.bottom);
        panelRect.height_ = std::min(panelRect.height_,
            static_cast<uint32_t>(static_cast<float>(displaySize.height) * FIXED_SOFT_KEYBOARD_PANEL_RATIO));
        panelRect.posX_ = ORIGIN_POS_X;
        panelRect.posY_ = static_cast<int32_t>(SafeSubtract(displaySize.height, panelRect.height_));
        // fixed keyboard rect
        keyboardRect.width_ =
            SafeSubtract(panelRect.width_, static_cast<uint32_t>(adjustInfo.left + adjustInfo.right));
        keyboardRect.height_ =
            SafeSubtract(panelRect.height_, static_cast<uint32_t>(adjustInfo.top + adjustInfo.bottom));
        keyboardRect.posY_ = panelRect.posY_ + static_cast<int32_t>(adjustInfo.top);
        keyboardRect.posX_ = panelRect.posX_ + static_cast<int32_t>(adjustInfo.left);
    } else {
        // floating keyboard rect
        keyboardRect = inputRect;
        if (panelFlag == PanelFlag::FLG_DETACHED) {
            keyboardRect.width_ = displaySize.width;
            keyboardRect.posX_ = ORIGIN_POS_X;
        }
        // floating panel rect
        panelRect.width_ = keyboardRect.width_ + static_cast<uint32_t>(adjustInfo.left + adjustInfo.right);
        panelRect.height_ = keyboardRect.height_ + static_cast<uint32_t>(adjustInfo.top + adjustInfo.bottom);
        panelRect.posY_ = keyboardRect.posY_ - adjustInfo.top;
        panelRect.posX_ = keyboardRect.posX_ - adjustInfo.left;
    }
    outputParam.rect = keyboardRect;
    outputParam.panelRect = panelRect;
}

std::tuple<std::vector<std::string>, std::vector<std::string>> InputMethodPanel::GetScreenStatus(
    const PanelFlag panelFlag)
{
    std::string flag = "invaildFlag";
    std::string foldStatus = "default";
    if (panelFlag == PanelFlag::FLG_FIXED) {
        flag = "fix";
    } else if (panelFlag == PanelFlag::FLG_FLOATING) {
        flag = "floating";
    } else if (panelFlag == PanelFlag::FLG_DETACHED) {
        flag = "detached";
    }
    if (IsDisplayUnfolded()) {
        foldStatus = "foldable";
    }
    std::vector<std::string> lanPanel = { flag, foldStatus, "landscape" };
    std::vector<std::string> porPanel = { flag, foldStatus, "portrait" };
    return std::make_tuple(lanPanel, porPanel);
}

int32_t InputMethodPanel::GetAdjustInfo(PanelFlag panelFlag, FullPanelAdjustInfo &fullPanelAdjustInfo)
{
    if (!IsNeedConfig()) {
        fullPanelAdjustInfo = {};
        IMSA_HILOGI("isNeedConfig is false.");
        return ErrorCode::NO_ERROR;
    }
    int32_t ret = InitAdjustInfo();
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to init adjust info, ret: %{public}d", ret);
        return ret;
    }
    auto keys = GetScreenStatus(panelFlag);
    auto landscapeKey = std::get<0>(keys);
    auto portraitKey = std::get<1>(keys);
    std::lock_guard<std::mutex> lock(panelAdjustLock_);
    auto lanIter = panelAdjust_.find(landscapeKey);
    auto porIter = panelAdjust_.find(portraitKey);
    if (lanIter != panelAdjust_.end()) {
        fullPanelAdjustInfo.landscape = lanIter->second;
    }
    if (porIter != panelAdjust_.end()) {
        fullPanelAdjustInfo.portrait = porIter->second;
    }
    IMSA_HILOGD("GetAdjustInfo, portrait: %{public}s, landscape: %{public}s",
        fullPanelAdjustInfo.portrait.ToString().c_str(), fullPanelAdjustInfo.landscape.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::UpdatePanelFLagToWindow(PanelFlag panelFlag)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before updating its flag.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    WindowGravity gravity = WindowGravity::WINDOW_GRAVITY_FLOAT;
    if (panelFlag == FLG_FIXED) {
        gravity = WindowGravity::WINDOW_GRAVITY_BOTTOM;
    } else {
        auto surfaceNode = window_->GetSurfaceNode();
        if (surfaceNode == nullptr) {
            IMSA_HILOGE("surfaceNode is nullptr!");
            return ErrorCode::ERROR_NULL_POINTER;
        }
        surfaceNode->SetFrameGravity(Rosen::Gravity::TOP_LEFT);
        if (auto rsUIContext = surfaceNode->GetRSUIContext()) {
            rsUIContext->GetRSTransaction()->FlushImplicitTransaction();
        } else {
            IMSA_HILOGE("ChangePanelFlag rsUIContext is nullptr!");
        }
    }
    if (!isScbEnable_) {
        auto ret = window_->SetWindowGravity(gravity, invalidGravityPercent);
        if (ret == WMError::WM_OK) {
            UpdatePanelFlag(panelFlag);
        }
        IMSA_HILOGI("flag: %{public}d, ret: %{public}d.", panelFlag, ret);
        return ret == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ChangePanelFlag(PanelFlag panelFlag)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.changeFlag", 1);
    HISTOGRAM_ENUMERATION("imekit.inputMethodEngine.panelFlag", panelFlag, PanelFlag::FLG_CANDIDATE_COLUMN);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before changing its flag.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (panelFlag_ == panelFlag) {
        return ErrorCode::NO_ERROR;
    }
    if (panelType_ == STATUS_BAR && panelFlag == PanelFlag::FLG_DETACHED) {
        IMSA_HILOGE("STATUS_BAR does not support FLG_DETACHED panel flag.");
        return ErrorCode::ERROR_INVALID_PANEL_TYPE;
    }
    if (panelType_ == STATUS_BAR) {
        IMSA_HILOGE("STATUS_BAR does not support changing panel flag; keep the flag used at creation.");
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    if (panelType_ == SOFT_KEYBOARD && panelFlag == FLG_CANDIDATE_COLUMN) {
        PanelStatusChangeToImc(InputWindowStatus::HIDE, { 0, 0, 0, 0 }, true);
    }
    auto previousFlag = panelFlag_;
    auto result = UpdatePanelFLagToWindow(panelFlag);
    if (result != ErrorCode::NO_ERROR) {
        return result;
    }
    auto enhancedParams = GetEnhancedLayoutParams();
    LayoutParams layoutParams = { enhancedParams.landscape.rect, enhancedParams.portrait.rect };
    if (panelFlag == FLG_DETACHED) {
        AdjustDetachedLayoutParams(previousFlag, layoutParams);
    }
    auto ret = AdjustPanelRect(panelFlag, layoutParams, true, true, false);
    if (ret == ErrorCode::NO_ERROR) {
        UpdatePanelFlag(panelFlag);
    }
    InputMethodAbility::GetInstance().NotifyPanelStatus(true, panelFlag);
    IMSA_HILOGI("flag: %{public}d, ret: %{public}d.", panelFlag, ret);
    return ret == ErrorCode::NO_ERROR ? ErrorCode::NO_ERROR : ErrorCode::ERROR_OPERATE_PANEL;
}

void InputMethodPanel::AdjustDetachedLayoutParams(PanelFlag previousFlag, LayoutParams &layoutParams)
{
    DisplaySize displaySize;
    auto ret = GetDisplaySize(displaySize);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetDisplaySize failed, detached width not overridden!");
        return;
    }
    layoutParams.landscapeRect.width_ = displaySize.landscape.width;
    layoutParams.portraitRect.width_ = displaySize.portrait.width;
    // FIXED panel position is determined by gravity, rect.posY is invalid;
    // keep the keyboard bottom-anchored so the position is unchanged after switching to detached.
    if (previousFlag == FLG_FIXED) {
        layoutParams.portraitRect.posY_ = static_cast<int32_t>(
            SafeSubtract(displaySize.portrait.height, layoutParams.portraitRect.height_));
        layoutParams.landscapeRect.posY_ = static_cast<int32_t>(
            SafeSubtract(displaySize.landscape.height, layoutParams.landscapeRect.height_));
    }
    IMSA_HILOGI("detached panel width override, portrait/landscape: %{public}u/%{public}u",
        displaySize.portrait.width, displaySize.landscape.width);
}

void InputMethodPanel::UpdatePanelFlag(PanelFlag newPanelFlag)
{
    panelFlag_ = newPanelFlag;
}

void InputMethodPanel::NotifySoftKeyBoardInfoChanged(PanelFlag panelFlag, InputWindowStatus status)
{
    if (panelType_ != PanelType::SOFT_KEYBOARD) {
        IMSA_HILOGD("%{public}d not soft keyboard!", panelType_);
        return;
    }
    auto displayId = ImfCommonConst::DEFAULT_DISPLAY_ID;
    if (status == InputWindowStatus::SHOW) {
        auto ret = GetDisplayId(displayId);
        if (ret != ErrorCode::NO_ERROR) {
            displayId = InputMethodAbility::GetInstance().GetInputAttribute().callingDisplayId;
        }
    }
    BoundImeInfo newBindImeInfo;
    newBindImeInfo.displayId = displayId;
    newBindImeInfo.panelFlag = panelFlag;
    newBindImeInfo.status = status;

    std::lock_guard<std::mutex> lock(bindImeInfoLock_);
    if (bindImeInfo_ == newBindImeInfo) {
        IMSA_HILOGD("same info:%{public}s!", newBindImeInfo.ToString().c_str());
        return;
    }
    auto oldBindImeInfo = bindImeInfo_;
    bindImeInfo_ = newBindImeInfo;
    if (status == InputWindowStatus::HIDE && oldBindImeInfo.status == status) {
        IMSA_HILOGD("always hide:%{public}s/%{public}s!", oldBindImeInfo.ToString().c_str(),
            newBindImeInfo.ToString().c_str());
        return;
    }
    if (panelFlag == PanelFlag::FLG_CANDIDATE_COLUMN
        && (oldBindImeInfo.panelFlag == panelFlag || oldBindImeInfo.panelFlag == PanelFlag::FLG_NONE)) {
        IMSA_HILOGD("candidate no need to deal:%{public}s/%{public}s!", oldBindImeInfo.ToString().c_str(),
            newBindImeInfo.ToString().c_str());
        return;
    }
    auto proxy = ImaUtils::GetImsaProxy();
    if (proxy == nullptr) {
        IMSA_HILOGE("proxy is nullptr!");
        return;
    }
    IMSA_HILOGD("notify:%{public}s/%{public}s!", oldBindImeInfo.ToString().c_str(), newBindImeInfo.ToString().c_str());
    proxy->NotifySoftKeyBoardInfoChanged(oldBindImeInfo, newBindImeInfo);
}

PanelType InputMethodPanel::GetPanelType()
{
    return panelType_;
}

PanelFlag InputMethodPanel::GetPanelFlag()
{
    return panelFlag_;
}

int32_t InputMethodPanel::ShowPanel(uint32_t windowId)
{
    IMSA_HILOGD("InputMethodPanel start.");
    WaitSetUIContent();
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before showing it.");
        return ErrorCode::ERROR_IMA_NULLPTR;
    }
    if (IsShowing()) {
        if (callingWindowId_ != windowId) {
            SetCallingWindow(windowId);
        }
        IMSA_HILOGI("panel already shown.");
        return ErrorCode::NO_ERROR;
    }
    bool isPortrait = IsDisplayPortrait();
    if (!isScbEnable_ && hasAdjustWithoutScb_ && isPortrait != isPortrait_) {
        auto layoutParams = GetKeyboardLayoutParams();
        AdjustLayoutWithoutScb(layoutParams);
    }
    auto ret = ShowKeyboardToWms(windowId);
    if (ret != ErrorCode::NO_ERROR) {
        return ret;
    }
    callingWindowId_ = windowId;
    IMSA_HILOGI("success, type/flag: %{public}d/%{public}d.", static_cast<int32_t>(panelType_),
        static_cast<int32_t>(panelFlag_));
    PanelStatusChange(InputWindowStatus::SHOW);
    if (!isScbEnable_) {
        PanelStatusChangeToImc(InputWindowStatus::SHOW, window_->GetRect());
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::ShowKeyboardToWms(uint32_t windowId)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before showing the keyboard.");
        return ErrorCode::ERROR_IMA_NULLPTR;
    }
    auto showKeyboardMode = GetImmersiveMode();
    auto effect = LoadImmersiveEffect();
    auto option = ConvertToWmEffect(showKeyboardMode, effect);
    const auto screenId = InputMethodAbility::GetInstance().GetInputAttribute().callingScreenId;
    IMSA_HILOGI("ShowPanel windowId: %{public}u screenId: %{public}" PRIu64 ".", windowId, screenId);
    InputMethodSyncTrace tracer("InputMethodPanel_ShowPanel");
    auto ret = window_->ShowKeyboard(windowId, screenId, option);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("ShowPanel error, err = %{public}d", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }

    auto currentMode = GetImmersiveMode();
    if (currentMode != showKeyboardMode) {
        auto newOption = ConvertToWmEffect(currentMode, effect);
        auto wmRet = window_->ChangeKeyboardEffectOption(newOption);
        if (wmRet == WMError::WM_OK) {
            IMSA_HILOGW("update mode after show, new: %{public}d, old:%{public}d", currentMode, showKeyboardMode);
        } else {
            IMSA_HILOGE("ChangeKeyboardEffectOption error, wmRet = %{public}d", wmRet);
        }
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetTextFieldAvoidInfo(double positionY, double height)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before setting text field avoidance.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    auto ret = window_->SetTextFieldAvoidInfo(positionY, height);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("SetTextFieldAvoidInfo error, err: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::HidePanel()
{
    IMSA_HILOGD("InputMethodPanel start");
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before hiding it.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (IsHidden()) {
        IMSA_HILOGI("panel already hidden.");
        return ErrorCode::NO_ERROR;
    }
    auto ret = WMError::WM_OK;
    {
        InputMethodSyncTrace tracer("InputMethodPanel_HidePanel");
        ret = window_->Hide();
    }
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("HidePanel error, err: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    IMSA_HILOGI("success, type/flag: %{public}d/%{public}d.", static_cast<int32_t>(panelType_),
        static_cast<int32_t>(panelFlag_));
    PanelStatusChange(InputWindowStatus::HIDE);
    if (!isScbEnable_) {
        PanelStatusChangeToImc(InputWindowStatus::HIDE, { 0, 0, 0, 0 });
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetCallingWindow(uint32_t windowId)
{
    IMSA_HILOGD("InputMethodPanel start, windowId: %{public}d.", windowId);
    if (windowId == callingWindowId_) {
        return ErrorCode::NO_ERROR;
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_PANEL_NOT_FOUND;
    }
    if (!IsShowing()) {
        IMSA_HILOGW("the keyboard is not showing");
        callingWindowId_ = windowId;
        return ErrorCode::NO_ERROR;
    }
    auto ret = window_->ChangeCallingWindowId(windowId);
    if (ret == WMError::WM_OK) {
        callingWindowId_ = windowId;
    }
    IMSA_HILOGI("ret: %{public}d, windowId: %{public}u", ret, windowId);
    return ret == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
}

int32_t InputMethodPanel::GetCallingWindowInfo(CallingWindowInfo &windowInfo)
{
    IMSA_HILOGD("InputMethodPanel start.");
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_PANEL_NOT_FOUND;
    }
    auto ret = window_->GetCallingWindowWindowStatus(callingWindowId_, windowInfo.status);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("get status failed, ret: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    ret = window_->GetCallingWindowRect(callingWindowId_, windowInfo.rect);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("get rect failed, ret: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    IMSA_HILOGI("status: %{public}u, rect[x/y/w/h]: [%{public}d/%{public}d/%{public}u/%{public}u].",
        static_cast<uint32_t>(windowInfo.status), windowInfo.rect.posX_, windowInfo.rect.posY_, windowInfo.rect.width_,
        windowInfo.rect.height_);
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetPrivacyMode(bool isPrivacyMode)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.setPrivacyMode", 1);
#endif
    IMSA_HILOGD("isPrivacyMode: %{public}d.", isPrivacyMode);
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before setting privacy mode.");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    auto ret = window_->SetPrivacyMode(isPrivacyMode);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("SetWindowPrivacyMode error, ret: %{public}d", ret);
        return static_cast<int32_t>(ret);
    }
    IMSA_HILOGD("end, isPrivacyMode: %{public}d.", isPrivacyMode);
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::PanelStatusChange(const InputWindowStatus &status)
{
    auto listener = GetPanelListener();
    if (listener == nullptr) {
        return;
    }
    if (status == InputWindowStatus::SHOW && showRegistered_) {
        IMSA_HILOGD("ShowPanel panelStatusListener_ is not nullptr.");
        listener->OnPanelStatus(windowId_, true);
    }
    if (status == InputWindowStatus::HIDE && hideRegistered_) {
        IMSA_HILOGD("HidePanel panelStatusListener_ is not nullptr.");
        listener->OnPanelStatus(windowId_, false);
    }
}

void InputMethodPanel::PanelStatusChangeToImc(
    const InputWindowStatus &status, const Rosen::Rect &rect, bool triggeredBySwitchCandidate)
{
    if (!triggeredBySwitchCandidate) {
        NotifySoftKeyBoardInfoChanged(panelFlag_, status);
    }
    ImeWindowInfo info;
    info.panelInfo.panelType = panelType_;
    info.panelInfo.panelFlag = panelFlag_;
    if (info.panelInfo.panelType != SOFT_KEYBOARD || info.panelInfo.panelFlag == FLG_CANDIDATE_COLUMN) {
        IMSA_HILOGW("no need to deal.");
        return;
    }
    auto proxy = ImaUtils::GetImsaProxy();
    if (proxy == nullptr) {
        IMSA_HILOGE("proxy is nullptr!");
        return;
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return;
    }
    auto panelRect = rect;
    if (status == InputWindowStatus::SHOW &&
        GetInputWindowAvoidArea(info.panelInfo.panelFlag, panelRect) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetInputWindowAvoidArea failed");
        return;
    }
    std::string name = window_->GetWindowName() + "/" + std::to_string(window_->GetWindowId());
    info.windowInfo.name = std::move(name);
    info.windowInfo.left = panelRect.posX_;
    info.windowInfo.top = panelRect.posY_;
    info.windowInfo.width = panelRect.width_;
    info.windowInfo.height = panelRect.height_;
    info.windowInfo.displayId = GetCurDisplayId();
    IMSA_HILOGD("rect: %{public}s, status: %{public}d, panelFlag: %{public}d.", panelRect.ToString().c_str(), status,
        info.panelInfo.panelFlag);
    proxy->PanelStatusChange(static_cast<uint32_t>(status), info);
}

int32_t InputMethodPanel::GetInputWindowAvoidArea(PanelFlag panelFlag, Rosen::Rect &windowRect)
{
    if (!isInEnhancedAdjust_.load() || panelFlag != PanelFlag::FLG_FIXED) {
        IMSA_HILOGD("ignore operation");
        return ErrorCode::NO_ERROR;
    }
    bool isPortrait = false;
    if (GetWindowOrientation(panelFlag, windowRect.width_, isPortrait) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetWindowOrientation");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    auto layoutParams = GetEnhancedLayoutParams();
    if (isPortrait) {
        windowRect.posY_ = windowRect.posY_ + layoutParams.portrait.avoidY;
        windowRect.height_ = layoutParams.portrait.avoidHeight;
    } else {
        windowRect.posY_ = windowRect.posY_ + layoutParams.landscape.avoidY;
        windowRect.height_ = layoutParams.landscape.avoidHeight;
    }
    IMSA_HILOGD("input window avoid area: %{public}s", windowRect.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

bool InputMethodPanel::IsShowing()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return false;
    }
    auto windowState = window_->GetWindowState();
    if (windowState == WindowState::STATE_SHOWN) {
        return true;
    }
    IMSA_HILOGD("windowState: %{public}d.", static_cast<int>(windowState));
    return false;
}

bool InputMethodPanel::IsHidden()
{
    auto windowState = window_->GetWindowState();
    if (windowState == WindowState::STATE_HIDDEN) {
        return true;
    }
    IMSA_HILOGD("windowState: %{public}d.", static_cast<int>(windowState));
    return false;
}

int32_t InputMethodPanel::SetUiContent(
    const std::string &contentInfo, napi_env env, std::shared_ptr<NativeReference> storage)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before setting UI content.");
        isWaitSetUiContent_ = false;
        return ErrorCode::ERROR_NULL_POINTER;
    }
    WMError ret = WMError::WM_OK;
    if (storage == nullptr) {
        ret = window_->NapiSetUIContent(contentInfo, env, nullptr);
    } else {
        ret = window_->NapiSetUIContent(contentInfo, env, storage->GetNapiValue());
    }
    if (ret != WMError::WM_OK) {
        isWaitSetUiContent_ = false;
        IMSA_HILOGE("NapiSetUIContent failed: %{public}d.", ret);
        return ret == WMError::WM_ERROR_INVALID_PARAM ? ErrorCode::ERROR_PARAMETER_CHECK_FAILED
                                                    : ErrorCode::ERROR_WINDOW_MANAGER;
    }
    WMError wmError = window_->SetTransparent(true);
    isWaitSetUiContent_ = false;
    IMSA_HILOGI("SetTransparent ret: %{public}u.", wmError);
    return wmError == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
}

int32_t InputMethodPanel::SetUiContentAni(
    const std::string &contentInfo, ani_env* env, ani_object storage)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("Panel window is null; create a panel successfully before setting UI content.");
        isWaitSetUiContent_ = false;
        return ErrorCode::ERROR_NULL_POINTER;
    }
    if (env == nullptr) {
        IMSA_HILOGE("env is nullptr, can not SetUiContentAni!");
        isWaitSetUiContent_ = false;
        return ErrorCode::ERROR_NULL_POINTER;
    }
    WMError ret = WMError::WM_OK;
    if (storage == nullptr) {
        ret = window_->AniSetUIContent(contentInfo, env, nullptr);
    } else {
        ret = window_->AniSetUIContent(contentInfo, env, storage);
    }
    if (ret != WMError::WM_OK) {
        isWaitSetUiContent_ = false;
        IMSA_HILOGE("AniSetUIContent failed: %{public}d.", ret);
        return ret == WMError::WM_ERROR_INVALID_PARAM ? ErrorCode::ERROR_PARAMETER_CHECK_FAILED
                                                    : ErrorCode::ERROR_WINDOW_MANAGER;
    }
    WMError wmError = window_->SetTransparent(true);
    isWaitSetUiContent_ = false;
    IMSA_HILOGI("SetTransparent ret: %{public}u.", wmError);
    return wmError == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
}

Ace::UIContent *InputMethodPanel::GetUIContent()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window is nullptr");
        return nullptr;
    }
    return window_->GetUIContent();
}

bool InputMethodPanel::SetPanelStatusListener(
    std::shared_ptr<PanelStatusListener> statusListener, const std::string &type)
{
    if (!MarkListener(type, true)) {
        return false;
    }
    IMSA_HILOGD("type: %{public}s.", type.c_str());
    if (type == "show" || type == "hide") {
        {
            std::lock_guard<std::mutex> lock(panelStatusListenerMutex_);
            if (panelStatusListener_ == nullptr) {
                IMSA_HILOGD("panelStatusListener_ is nullptr, need to be set");
                panelStatusListener_ = std::move(statusListener);
            }
        }
        auto listener = GetPanelListener();
        if (window_ != nullptr) {
            if (type == "show" && IsShowing() && listener != nullptr) {
                listener->OnPanelStatus(windowId_, true);
            }
            if (type == "hide" && IsHidden() && listener != nullptr) {
                listener->OnPanelStatus(windowId_, false);
            }
        }
    }
    if (type == "sizeChange" || type == "sizeUpdate") {
        return SetPanelSizeChangeListener(statusListener);
    }
    return true;
}

bool InputMethodPanel::SetPanelSizeChangeListener(std::shared_ptr<PanelStatusListener> statusListener)
{
    if (panelType_ != PanelType::SOFT_KEYBOARD ||
        (panelFlag_ != PanelFlag::FLG_FIXED && panelFlag_ != PanelFlag::FLG_FLOATING)) {
        return true;
    }
    {
        std::lock_guard<std::mutex> lock(panelStatusListenerMutex_);
        if (panelStatusListener_ == nullptr && statusListener != nullptr) {
            panelStatusListener_ = std::move(statusListener);
        }
    }
    std::lock_guard<std::mutex> lock(windowListenerLock_);
    if (windowChangedListener_ != nullptr) {
        IMSA_HILOGD("windowChangedListener already registered.");
        return true;
    }
    windowChangedListener_ = new (std::nothrow)
        WindowChangeListenerImpl([this](WindowSize windowSize) { SizeChange(windowSize); });
    if (windowChangedListener_ == nullptr || window_ == nullptr) {
        IMSA_HILOGE("observer or window_ is nullptr!");
        return false;
    }
    auto ret = window_->RegisterWindowChangeListener(windowChangedListener_);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("RegisterWindowChangeListener error: %{public}d!", ret);
        return false;
    }
    return true;
}

void InputMethodPanel::ClearPanelListener(const std::string &type)
{
    if (!MarkListener(type, false)) {
        return;
    }
    IMSA_HILOGD("type: %{public}s.", type.c_str());
    if (!sizeChangeRegistered_ && !sizeUpdateRegistered_ && windowChangedListener_ != nullptr && window_ != nullptr) {
        auto ret = window_->UnregisterWindowChangeListener(windowChangedListener_);
        IMSA_HILOGI("UnregisterWindowChangeListener ret: %{public}d.", ret);
        windowChangedListener_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(panelStatusListenerMutex_);
        if (panelStatusListener_ == nullptr) {
            IMSA_HILOGD("panelStatusListener_ not set, don't need to remove.");
            return;
        }
        if (showRegistered_ || hideRegistered_ || sizeChangeRegistered_ || sizeUpdateRegistered_) {
            return;
        }
        panelStatusListener_ = nullptr;
    }
}

std::shared_ptr<PanelStatusListener> InputMethodPanel::GetPanelListener()
{
    std::lock_guard<std::mutex> lock(panelStatusListenerMutex_);
    return panelStatusListener_;
}

bool InputMethodPanel::MarkListener(const std::string &type, bool isRegister)
{
    if (type == "show") {
        showRegistered_ = isRegister;
    } else if (type == "hide") {
        hideRegistered_ = isRegister;
    } else if (type == "sizeChange") {
        sizeChangeRegistered_ = isRegister;
    } else if (type == "sizeUpdate") {
        sizeUpdateRegistered_ = isRegister;
    } else {
        IMSA_HILOGE("type error!");
        return false;
    }
    return true;
}

uint32_t InputMethodPanel::GenerateSequenceId()
{
    uint32_t seqId = ++sequenceId_;
    if (seqId == std::numeric_limits<uint32_t>::max()) {
        return ++sequenceId_;
    }
    return seqId;
}

bool InputMethodPanel::IsSizeValid(uint32_t width, uint32_t height)
{
    if (width > INT32_MAX || height > INT32_MAX) {
        IMSA_HILOGE("width or height over maximum!");
        return false;
    }
    auto defaultDisplay = GetCurDisplay();
    if (defaultDisplay == nullptr) {
        IMSA_HILOGE("GetDefaultDisplay failed!");
        return false;
    }
    float ratio = panelType_ == PanelType::SOFT_KEYBOARD && panelFlag_ == PanelFlag::FLG_FIXED ?
        FIXED_SOFT_KEYBOARD_PANEL_RATIO :
        NON_FIXED_SOFT_KEYBOARD_PANEL_RATIO;
    auto defaultDisplayHeight = defaultDisplay->GetHeight();
    auto defaultDisplayWidth = defaultDisplay->GetWidth();
    if (static_cast<float>(height) > defaultDisplayHeight * ratio ||
        static_cast<int32_t>(width) > defaultDisplayWidth) {
        IMSA_HILOGE("param is invalid, defaultDisplay height: %{public}d, defaultDisplay width %{public}d, target "
                    "height: %{public}u, target width: %{public}u!",
            defaultDisplayHeight, defaultDisplayWidth, height, width);
        return false;
    }
    return true;
}

WindowSize InputMethodPanel::GetKeyboardSize()
{
    std::lock_guard<std::mutex> lock(keyboardSizeLock_);
    return keyboardSize_;
}

int32_t InputMethodPanel::SizeChange(const WindowSize &size)
{
    IMSA_HILOGD("InputMethodPanel start.");
    IMSA_HILOGI("type/flag: %{public}d/%{public}d, width/height: %{public}d/%{public}d.",
        static_cast<int32_t>(panelType_), static_cast<int32_t>(panelFlag_), static_cast<int32_t>(size.width),
        static_cast<int32_t>(size.height));
    {
        std::lock_guard<std::mutex> lock(keyboardSizeLock_);
        keyboardSize_ = size;
    }
    auto listener = GetPanelListener();
    if (listener == nullptr) {
        IMSA_HILOGD("panelStatusListener_ is nullptr");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    PanelAdjustInfo keyboardArea;
    if (isInEnhancedAdjust_.load() && GetKeyboardArea(panelFlag_, size, keyboardArea) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetKeyboardArea");
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    if (sizeChangeRegistered_) {
        listener->OnSizeChange(windowId_, size, keyboardArea, "sizeChange");
    }
    if (sizeUpdateRegistered_) {
        listener->OnSizeChange(windowId_, size, keyboardArea, "sizeUpdate");
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetKeyboardArea(PanelFlag panelFlag, const WindowSize &size, PanelAdjustInfo &keyboardArea)
{
    bool isPortrait = false;
    if (GetWindowOrientation(panelFlag, size.width, isPortrait) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetWindowOrientation");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    FullPanelAdjustInfo adjustInfo;
    if (GetAdjustInfo(panelFlag, adjustInfo) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed");
        return ErrorCode::ERROR_BAD_PARAMETERS;
    }
    if (isPortrait) {
        keyboardArea = adjustInfo.portrait;
        keyboardArea.top = GetEnhancedLayoutParams().portrait.avoidY;
    } else {
        keyboardArea = adjustInfo.landscape;
        keyboardArea.top = GetEnhancedLayoutParams().landscape.avoidY;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetWindowOrientation(PanelFlag panelFlag, uint32_t windowWidth, bool &isPortrait)
{
    if (panelFlag != PanelFlag::FLG_FIXED) {
        isPortrait = IsDisplayPortrait();
        return ErrorCode::NO_ERROR;
    }
    DisplaySize displaySize;
    if (GetDisplaySize(displaySize) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetDisplaySize");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (displaySize.portrait.width == displaySize.portrait.height) {
        isPortrait = IsDisplayPortrait();
        return ErrorCode::NO_ERROR;
    }
    if (windowWidth == displaySize.portrait.width) {
        isPortrait = true;
    }
    if (windowWidth == displaySize.landscape.width) {
        isPortrait = false;
    }
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::RegisterKeyboardPanelInfoChangeListener()
{
    kbPanelInfoListener_ = new (std::nothrow)
        KeyboardPanelInfoChangeListener([this](const KeyboardPanelInfo &keyboardPanelInfo) {
            OnKeyboardPanelInfoChange(keyboardPanelInfo);
        });
    if (kbPanelInfoListener_ == nullptr) {
        return;
    }
    if (window_ == nullptr) {
        return;
    }
    auto ret = window_->RegisterKeyboardPanelInfoChangeListener(kbPanelInfoListener_);
    IMSA_HILOGD("ret: %{public}d.", ret);
}

void InputMethodPanel::OnKeyboardPanelInfoChange(const Rosen::KeyboardPanelInfo &keyboardPanelInfo)
{
    std::lock_guard<std::mutex> lock(panelStatusChangeMutex_);
    IMSA_HILOGI("isShowing/isVisible_: %{public}d/%{public}d", keyboardPanelInfo.isShowing_, isVisible_.load());
    if (keyboardPanelInfo.isShowing_ && !isVisible_.load()) {
        IMSA_HILOGD("window invisible now, cancel this showing notification");
        return;
    }
    OnPanelHeightChange(keyboardPanelInfo);
    HandleKbPanelInfoChange(keyboardPanelInfo);
}

void InputMethodPanel::OnPanelHeightChange(const Rosen::KeyboardPanelInfo &keyboardPanelInfo)
{
    auto heightChangeHandler = GetPanelHeightCallback();
    if (heightChangeHandler == nullptr) {
        return;
    }
    if (!isInEnhancedAdjust_.load()) {
        heightChangeHandler(keyboardPanelInfo.rect_.height_, panelFlag_);
        return;
    }
    bool isPortrait = false;
    if (GetWindowOrientation(panelFlag_, keyboardPanelInfo.rect_.width_, isPortrait) != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("failed to GetWindowOrientation");
        return;
    }
    if (!keyboardPanelInfo.isShowing_) {
        heightChangeHandler(0, panelFlag_);
        return;
    }
    if (isPortrait) {
        heightChangeHandler(GetEnhancedLayoutParams().portrait.avoidHeight, panelFlag_);
    } else {
        heightChangeHandler(GetEnhancedLayoutParams().landscape.avoidHeight, panelFlag_);
    }
}

void InputMethodPanel::UnregisterKeyboardPanelInfoChangeListener()
{
    if (window_ == nullptr) {
        return;
    }
    auto ret = window_->UnregisterKeyboardPanelInfoChangeListener(kbPanelInfoListener_);
    kbPanelInfoListener_ = nullptr;
    IMSA_HILOGD("ret: %{public}d.", ret);
}

void InputMethodPanel::HandleKbPanelInfoChange(const KeyboardPanelInfo &keyboardPanelInfo)
{
    IMSA_HILOGD("start, isShowing: %{public}d", keyboardPanelInfo.isShowing_);
    InputWindowStatus status = InputWindowStatus::HIDE;
    if (keyboardPanelInfo.isShowing_) {
        status = InputWindowStatus::SHOW;
    }
    PanelStatusChangeToImc(status, keyboardPanelInfo.rect_);
}

bool InputMethodPanel::IsDisplayPortrait()
{
    auto defaultDisplay = GetCurDisplay();
    if (defaultDisplay == nullptr) {
        IMSA_HILOGE("GetDefaultDisplay failed!");
        return false;
    }
    auto width = defaultDisplay->GetWidth();
    auto height = defaultDisplay->GetHeight();
    if (width != height) {
        return width < height;
    }
    auto displayInfo = defaultDisplay->GetDisplayInfo();
    if (displayInfo == nullptr) {
        IMSA_HILOGE("GetDisplayInfo failed");
        return false;
    }
    auto orientation = displayInfo->GetDisplayOrientation();
    IMSA_HILOGI("width equals to height, orientation: %{public}u", static_cast<uint32_t>(orientation));
    return orientation == DisplayOrientation::PORTRAIT || orientation == DisplayOrientation::PORTRAIT_INVERTED;
}

bool InputMethodPanel::IsDisplayUnfolded()
{
    if (Rosen::DisplayManager::GetInstance().IsFoldable()) {
        Rosen::FoldStatus foldStatus = Rosen::DisplayManager::GetInstance().GetFoldStatus();
        IMSA_HILOGI("DMS foldStatus: %{public}u", static_cast<uint32_t>(foldStatus));
        return !(foldStatus == Rosen::FoldStatus::FOLDED ||
            foldStatus == Rosen::FoldStatus::FOLD_STATE_FOLDED_WITH_SECOND_HALF_FOLDED ||
                foldStatus == Rosen::FoldStatus::FOLD_STATE_FOLDED_WITH_SECOND_EXPAND);
    }
    return false;
}

bool InputMethodPanel::IsSizeValid(
    PanelFlag panelFlag, uint32_t width, uint32_t height, int32_t displayWidth, int32_t displayHeight)
{
    if (width > INT32_MAX || height > INT32_MAX) {
        IMSA_HILOGE("width or height over maximum!");
        return false;
    }
    float ratio = panelType_ == PanelType::SOFT_KEYBOARD && panelFlag == PanelFlag::FLG_FIXED ?
        FIXED_SOFT_KEYBOARD_PANEL_RATIO :
        NON_FIXED_SOFT_KEYBOARD_PANEL_RATIO;
    if (static_cast<float>(height) > displayHeight * ratio) {
        IMSA_HILOGE("height is invalid, defaultDisplay height: %{public}d, target height: %{public}u!",
            displayHeight, height);
        return false;
    }
    if (panelFlag == PanelFlag::FLG_DETACHED) {
        return true;
    }
    if (static_cast<int32_t>(width) > displayWidth) {
        IMSA_HILOGE("width is invalid, defaultDisplay width: %{public}d, target width: %{public}u!",
            displayWidth, width);
        return false;
    }
    return true;
}

void InputMethodPanel::SetPanelHeightCallback(CallbackFunc heightCallback)
{
    std::lock_guard<std::mutex> lock(heightCallbackMutex_);
    panelHeightCallback_ = std::move(heightCallback);
}

InputMethodPanel::CallbackFunc InputMethodPanel::GetPanelHeightCallback()
{
    std::lock_guard<std::mutex> lock(heightCallbackMutex_);
    return panelHeightCallback_;
}

int32_t InputMethodPanel::GetDensityDpi(float &densityDpi)
{
    auto defaultDisplay = GetCurDisplay();
    if (defaultDisplay == nullptr) {
        IMSA_HILOGE("GetDefaultDisplay failed!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    auto displayInfo = defaultDisplay->GetDisplayInfo();
    if (displayInfo == nullptr) {
        IMSA_HILOGE("GetDisplayInfo failed!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    densityDpi = displayInfo->GetDensityInCurResolution();
    IMSA_HILOGI("densityDpi: %{public}f", densityDpi);
    if (densityDpi <= 0) {
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetDisplaySize(DisplaySize &size)
{
    auto defaultDisplay = GetCurDisplay();
    if (defaultDisplay == nullptr) {
        IMSA_HILOGE("GetDefaultDisplay failed!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    size.screenId = defaultDisplay->GetScreenId();
    auto width = defaultDisplay->GetWidth();
    auto height = defaultDisplay->GetHeight();
    if (width < height) {
        size.portrait = { .width = width, .height = height };
        size.landscape = { .width = height, .height = width };
    } else {
        size.portrait = { .width = height, .height = width };
        size.landscape = { .width = width, .height = height };
    }
    return ErrorCode::NO_ERROR;
}

void InputMethodPanel::SetImmersiveEffectToNone()
{
    auto currentEffect = LoadImmersiveEffect();
    if (currentEffect.gradientHeight == 0) {
        currentEffect.gradientMode = GradientMode::NONE;
        currentEffect.fluidLightMode = FluidLightMode::NONE;
        StoreImmersiveEffect(currentEffect);
        return;
    }

    // The SetImmersiveEffect API must be called after the AdjustPanelRect API is called.
    auto layoutParams = GetKeyboardLayoutParams();
    Rosen::KeyboardLayoutParams emptyParams;
    if (layoutParams == emptyParams) {
        IMSA_HILOGW("set gradientHeight to zero");
        return;
    }

    currentEffect.gradientHeight = 0;
    currentEffect.gradientMode = GradientMode::NONE;
    currentEffect.fluidLightMode = FluidLightMode::NONE;
    auto ret = AdjustLayout(layoutParams, currentEffect, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("adjust failed, ret: %{public}d", ret);
        return;
    }
    StoreImmersiveEffect(currentEffect);
    UpdateImmersiveHotArea();
    IMSA_HILOGW("set gradientHeight to zero and adjust layout success");
}

int32_t InputMethodPanel::SetImmersiveMode(ImmersiveMode mode)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_ENUMERATION("imekit.inputMethodEngine.panel.setImmersiveMode",
        static_cast<uint32_t>(mode), static_cast<uint32_t>(ImmersiveMode::END));
#endif
    if ((mode != ImmersiveMode::NONE_IMMERSIVE && mode != ImmersiveMode::LIGHT_IMMERSIVE &&
        mode != ImmersiveMode::DARK_IMMERSIVE)) {
        IMSA_HILOGE("invalid mode: %{public}d", mode);
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }

    auto currentMode = GetImmersiveMode();
    if (!IsShowing()) {
        if (mode != currentMode && mode == ImmersiveMode::NONE_IMMERSIVE) {
            SetImmersiveEffectToNone();
        }
        StoreImmersiveMode(mode);
        IMSA_HILOGD("window is not show, mode: %{public}d", mode);
        return ErrorCode::NO_ERROR;
    }

    if (window_ == nullptr) {
        IMSA_HILOGE("window is null");
        return ErrorCode::ERROR_IME;
    }

    if (mode != currentMode && mode == ImmersiveMode::NONE_IMMERSIVE) {
        SetImmersiveEffectToNone();
    }
    KeyboardEffectOption option = ConvertToWmEffect(mode, LoadImmersiveEffect());
    // call window manager to set immersive mode
    auto ret = window_->ChangeKeyboardEffectOption(option);
    if (ret == WMError::WM_DO_NOTHING) {
        IMSA_HILOGW("repeat set mode new:%{public}d, old:%{public}d", mode, currentMode);
        return ErrorCode::NO_ERROR;
    }
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("ChangeKeyboardEffectOption failed, ret: %{public}d", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    StoreImmersiveMode(mode);
    IMSA_HILOGI("SetImmersiveMode success, mode: %{public}d", mode);
    return ErrorCode::NO_ERROR;
}

bool InputMethodPanel::IsValidGradientHeight(uint32_t gradientHeight)
{
    if (gradientHeight > INT32_MAX) {
        IMSA_HILOGE("gradientHeight over maximum!");
        return false;
    }
    DisplaySize displaySize;
    auto ret = GetDisplaySize(displaySize);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("Get portrait display size failed, ret: %{public}d", ret);
        return false;
    }

    if (static_cast<float>(gradientHeight) > displaySize.portrait.height * GRADIENT_HEIGHT_RATIO) {
        IMSA_HILOGE("invalid gradientHeight:%{public}u, portraitHeight:%{public}u", gradientHeight,
            displaySize.portrait.height);
        return false;
    }

    if (static_cast<float>(gradientHeight) > displaySize.landscape.height * GRADIENT_HEIGHT_RATIO) {
        IMSA_HILOGE("invalid gradientHeight:%{public}u, landscapeHeight:%{public}u", gradientHeight,
            displaySize.landscape.height);
        return false;
    }

    return true;
}

int32_t InputMethodPanel::IsValidParam(const ImmersiveEffect &effect, const KeyboardLayoutParams &layoutParams)
{
    if (effect.gradientMode < GradientMode::NONE || effect.gradientMode >= GradientMode::END ||
        effect.fluidLightMode < FluidLightMode::NONE || effect.fluidLightMode >= FluidLightMode::END) {
        IMSA_HILOGE("invalid effect, gradientMpde:%{public}d, fluidLightMode:%{public}d", effect.gradientMode,
            effect.fluidLightMode);
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }

    // The gradient mode and the fluid light mode can only be used when the immersive mode is enabled.
    if (GetImmersiveMode() == ImmersiveMode::NONE_IMMERSIVE) {
        if (effect.gradientMode != GradientMode::NONE || effect.fluidLightMode != FluidLightMode::NONE ||
            effect.gradientHeight != 0) {
            IMSA_HILOGE("immersiveMode is NONE, but gradientMode=%{public}d, fluidLightMode=%{public}d",
                effect.gradientMode, effect.fluidLightMode);
            return ErrorCode::ERROR_IMA_INVALID_IMMERSIVE_EFFECT;
        }
        return ErrorCode::NO_ERROR;
    }

    // The fluid light mode can only be used when the gradient mode is enabled.
    if (effect.gradientMode == GradientMode::NONE && effect.fluidLightMode != FluidLightMode::NONE) {
        IMSA_HILOGE("gradientMode is NONE, but fluidLightMode=%{public}d", effect.fluidLightMode);
        return ErrorCode::ERROR_IMA_INVALID_IMMERSIVE_EFFECT;
    }

    if (effect.gradientMode == GradientMode::NONE && effect.gradientHeight != 0) {
        IMSA_HILOGE("gradientMode is NONE, but gradientHeight:%{public}u", effect.gradientHeight);
        return ErrorCode::ERROR_IMA_INVALID_IMMERSIVE_EFFECT;
    }

    // Only system applications can set the fluid light mode.
    if (!InputMethodAbility::GetInstance().IsSystemApp() && effect.fluidLightMode != FluidLightMode::NONE) {
        IMSA_HILOGE("only system app can set fluidLightMode:%{public}d", effect.fluidLightMode);
        return ErrorCode::ERROR_STATUS_SYSTEM_PERMISSION;
    }

    // The gradient height cannot be greater than the screen height * GRADIENT_HEIGHT_RATIO.
    if (!IsValidGradientHeight(effect.gradientHeight)) {
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }

    // The SetImmersiveEffect API must be called after the AdjustPanelRect API is called.
    Rosen::KeyboardLayoutParams emptyParams;
    if (layoutParams == emptyParams) {
        IMSA_HILOGE("adjust is not call, %{public}s", effect.ToString().c_str());
        return ErrorCode::ERROR_IMA_PRECONDITION_REQUIRED;
    }
    return ErrorCode::NO_ERROR;
}

bool InputMethodPanel::IsImmersiveEffectSupported()
{
    static int32_t isSupport = 0;
    static std::mutex isSupportMutex;
    if (isSupport != 0) {
        return isSupport == 1 ? true : false;
    }

    std::lock_guard<std::mutex> lock(isSupportMutex);
    bool isSupportTemp = false;
    int32_t ret = InputMethodAbility::GetInstance().IsCapacitySupport(
        static_cast<int32_t>(CapacityType::IMMERSIVE_EFFECT), isSupportTemp);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("IsCapacitySupport failed, ret:%{public}d", ret);
        return false;
    }

    if (isSupportTemp) {
        isSupport = 1;
    } else {
        isSupport = -1;
    }
    IMSA_HILOGI("isSupportTemp:%{public}d", isSupportTemp);
    return isSupportTemp;
}

KeyboardEffectOption InputMethodPanel::ConvertToWmEffect(ImmersiveMode mode, const ImmersiveEffect &effect)
{
    KeyboardEffectOption option;
    option.blurHeight_ = effect.gradientHeight;
    option.viewMode_ = static_cast<KeyboardViewMode>(mode);
    option.gradientMode_ = static_cast<KeyboardGradientMode>(effect.gradientMode);
    option.flowLightMode_ = static_cast<KeyboardFlowLightMode>(effect.fluidLightMode);
    IMSA_HILOGD("effect: %{public}s", effect.ToString().c_str());
    return option;
}

void InputMethodPanel::UpdateImmersiveHotArea()
{
    auto hotAreas = GetHotAreas();
    if (!hotAreas.isSet) {
        return;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(panelFlag_, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed ret: %{public}d", ret);
        return;
    }
    CalculateHotAreas(GetEnhancedLayoutParams(), GetKeyboardLayoutParams(), adjustInfo, hotAreas);
    auto wmsHotAreas = ConvertToWMSHotArea(hotAreas);
    WMError result = window_->SetKeyboardTouchHotAreas(wmsHotAreas);
    if (result != WMError::WM_OK) {
        IMSA_HILOGE("SetKeyboardTouchHotAreas error, err: %{public}d!", result);
        return;
    }
    IMSA_HILOGI("success, portrait: %{public}s", HotArea::ToString(hotAreas.portrait.keyboardHotArea).c_str());
    IMSA_HILOGI("success, landscape: %{public}s", HotArea::ToString(hotAreas.landscape.keyboardHotArea).c_str());
}

int32_t InputMethodPanel::SetImmersiveEffect(const ImmersiveEffect &effect)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.setImmersiveEffect", 1);
#endif
    if (!IsImmersiveEffectSupported()) {
        IMSA_HILOGE("immersive effect is not supported");
        return ErrorCode::ERROR_DEVICE_UNSUPPORTED;
    }
    auto layoutParams = GetKeyboardLayoutParams();
    auto ret = IsValidParam(effect, layoutParams);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("invalid param, ret:%{public}d", ret);
        return ret;
    }

    // adjust again
    auto currentEffect = LoadImmersiveEffect();
    if (currentEffect == effect) {
        IMSA_HILOGW("repeat invalid param, ret:%{public}s", effect.ToString().c_str());
        return ErrorCode::NO_ERROR;
    }
    ImmersiveEffect targetEffect = effect;
    if (currentEffect.gradientMode != effect.gradientMode && effect.gradientMode == GradientMode::NONE) {
        targetEffect =
            { .gradientHeight = 0, .gradientMode = GradientMode::NONE, .fluidLightMode = FluidLightMode::NONE };
    }
    ret = AdjustLayout(layoutParams, targetEffect, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("AdjustLayout failed, ret:%{public}d", ret);
        return ret;
    }
    UpdateImmersiveHotArea();

    if (!IsShowing()) {
        StoreImmersiveEffect(targetEffect);
        IMSA_HILOGW("keyboard is not showing, do nothing");
        return ErrorCode::NO_ERROR;
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    return HandleImmersiveEffectWhenShowing(targetEffect);
}


int32_t InputMethodPanel::HandleImmersiveEffectWhenShowing(const ImmersiveEffect &targetEffect)
{
    auto mode = GetImmersiveMode();
    KeyboardEffectOption option = ConvertToWmEffect(mode, targetEffect);
    // call window manager to set immersive mode
    auto wmRet = window_->ChangeKeyboardEffectOption(option);
    if (wmRet == WMError::WM_DO_NOTHING) {
        IMSA_HILOGW("repeat set mode new:, old:%{public}d", mode);
        StoreImmersiveEffect(targetEffect);
        return ErrorCode::NO_ERROR;
    }
    if (wmRet != WMError::WM_OK) {
        IMSA_HILOGE("ChangeKeyboardViewMode failed, wmRet: %{public}d", wmRet);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    StoreImmersiveEffect(targetEffect);
    IMSA_HILOGI("success, %{public}s", targetEffect.ToString().c_str());
    return ErrorCode::NO_ERROR;
}

ImmersiveMode InputMethodPanel::GetImmersiveMode()
{
    std::lock_guard<std::mutex> lock(immersiveModeMutex_);
    IMSA_HILOGD("mode: %{public}d", immersiveMode_);
    return immersiveMode_;
}

void InputMethodPanel::StoreImmersiveMode(ImmersiveMode mode)
{
    std::lock_guard<std::mutex> lock(immersiveModeMutex_);
    immersiveMode_ = mode;
}

void InputMethodPanel::SetHotAreas(const HotAreas &hotAreas)
{
    std::lock_guard<std::mutex> lock(hotAreasLock_);
    hotAreas_ = hotAreas;
}

HotAreas InputMethodPanel::GetHotAreas()
{
    std::lock_guard<std::mutex> lock(hotAreasLock_);
    return hotAreas_;
}

sptr<Rosen::Display> InputMethodPanel::GetCurDisplay()
{
    IMSA_HILOGD("enter!!");
    uint64_t displayId = GetCurDisplayId();
    auto displayInfo = Rosen::DisplayManager::GetInstance().GetDisplayById(displayId);
    if (displayInfo == nullptr) {
        IMSA_HILOGE("get display info err:%{public}" PRIu64 "!", displayId);
        displayInfo = Rosen::DisplayManager::GetInstance().GetDefaultDisplay();
    }
    return displayInfo;
}

uint64_t InputMethodPanel::GetCurDisplayId()
{
    return InputMethodAbility::GetInstance().GetInputAttribute().callingDisplayId;
}

bool InputMethodPanel::IsInMainDisplay()
{
    IMSA_HILOGD("enter!!");
    return GetCurDisplayId() == MAIN_DISPLAY_ID;
}

void InputMethodPanel::SetIgnoreAdjustInputTypes(const std::vector<int32_t> &inputTypes)
{
    std::lock_guard<std::mutex> lock(ignoreAdjustInputTypeLock_);
    ignoreAdjustInputTypes_ = inputTypes;
}

std::vector<int32_t> InputMethodPanel::GetIgnoreAdjustInputTypes()
{
    std::lock_guard<std::mutex> lock(ignoreAdjustInputTypeLock_);
    return ignoreAdjustInputTypes_;
}

bool InputMethodPanel::IsNeedConfig(bool ignoreIsMainDisplay)
{
    if (!parseAdjustSuccess_.load()) {
        return false;
    }
    bool needConfig = true;
    bool isSpecialInputType = false;
    auto inputType = InputMethodAbility::GetInstance().GetInputType();
    if (!isIgnorePanelAdjustInitialized_.load()) {
        IgnoreSysPanelAdjust ignoreSysPanelAdjust;
        auto isSuccess = SysCfgParser::ParseIgnoreSysPanelAdjust(ignoreSysPanelAdjust);
        if (isSuccess) {
            SetIgnoreAdjustInputTypes(ignoreSysPanelAdjust.inputType);
        }
        isIgnorePanelAdjustInitialized_.store(true);
    }
    std::vector<int32_t> ignoreAdjustInputTypes = GetIgnoreAdjustInputTypes();
    auto it = std::find_if(
        ignoreAdjustInputTypes.begin(), ignoreAdjustInputTypes.end(), [inputType](const int32_t &mInputType) {
            return static_cast<int32_t>(inputType) == mInputType;
        });
    isSpecialInputType = (it != ignoreAdjustInputTypes.end());
    if (isSpecialInputType) {
        needConfig = false;
    }
    if (!ignoreIsMainDisplay && !IsInMainDisplay()) {
        needConfig = false;
    }
    IMSA_HILOGD("isNeedConfig is %{public}d", needConfig);
    return needConfig;
}

int32_t InputMethodPanel::SetShadow(const Shadow &shadow)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.setShadow", 1);
#endif
    if (!InputMethodAbility::GetInstance().IsSystemApp()) {
        return ErrorCode::ERROR_STATUS_SYSTEM_PERMISSION;
    }
    if (panelType_ == PanelType::SOFT_KEYBOARD && panelFlag_ == PanelFlag::FLG_FIXED) {
        return ErrorCode::ERROR_INVALID_PANEL_FLAG;
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (shadow.radius == 0.0f) {
        if (panelType_ == PanelType::SOFT_KEYBOARD && isScbEnable_) {
            Rosen::ShadowsInfo shadowsInfo = Rosen::ShadowsInfo(shadow.radius,
                shadow.color, shadow.offsetX, shadow.offsetY, true, false, false, false);
            auto ret = window_->SyncShadowsToComponent(shadowsInfo);
            return CovertSetShadowResult(ret, SetShadowOperation::SYNC_TO_COMPONENT);
        }
        auto ret = window_->SetShadowRadius(shadow.radius);
        return CovertSetShadowResult(ret, SetShadowOperation::SET_WINDOW_RADIUS);
    }
    uint32_t colorValue = 0;
    if (shadow.radius < 0.0f || !ColorParser::Parse(shadow.color, colorValue)) {
        return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
    }
    auto ret = SetWindowShadow(shadow);
    IMSA_HILOGI("SetWindowShadow success.");
    return ret;
}

int32_t InputMethodPanel::SetWindowShadow(const Shadow &shadow)
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (panelType_ == PanelType::SOFT_KEYBOARD && isScbEnable_) {
        Rosen::ShadowsInfo shadowsInfo = Rosen::ShadowsInfo(shadow.radius,
            shadow.color, shadow.offsetX, shadow.offsetY, true, true, true, true);
        auto ret = window_->SyncShadowsToComponent(shadowsInfo);
        return CovertSetShadowResult(ret, SetShadowOperation::SYNC_TO_COMPONENT);
    }
    auto ret = window_->SetShadowRadius(shadow.radius);
    if (ret != WMError::WM_OK) {
        return CovertSetShadowResult(ret, SetShadowOperation::SET_WINDOW_RADIUS);
    }
    ret = window_->SetShadowColor(shadow.color);
    if (ret != WMError::WM_OK) {
        return CovertSetShadowResult(ret, SetShadowOperation::SET_WINDOW_COLOR);
    }
    ret = window_->SetShadowOffsetX(shadow.offsetX);
    if (ret != WMError::WM_OK) {
        return CovertSetShadowResult(ret, SetShadowOperation::SET_WINDOW_OFFSETX);
    }
    ret = window_->SetShadowOffsetY(shadow.offsetY);
    return CovertSetShadowResult(ret, SetShadowOperation::SET_WINDOW_OFFSETY);
}

int32_t InputMethodPanel::CovertSetShadowResult(const Rosen::WMError ret, const SetShadowOperation operation)
{
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("SetShadow operation %{public}d error: %{public}d!", static_cast<int32_t>(operation), ret);
        return ret == WMError::WM_ERROR_INVALID_PARAM ? ErrorCode::ERROR_PARAMETER_CHECK_FAILED :
                                                        ErrorCode::ERROR_WINDOW_MANAGER;
    }
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::SetKeepScreenOn(bool isKeepScreenOn)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.setKeepScreenOn", 1);
#endif
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    auto ret = window_->SetKeepScreenOn(isKeepScreenOn);
    if (ret != WMError::WM_OK) {
        IMSA_HILOGE("SetKeepScreenOn error: %{public}d!", ret);
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    IMSA_HILOGD("SetKeepScreenOn success");
    return ErrorCode::NO_ERROR;
}

Rosen::KeyboardLayoutParams InputMethodPanel::GetKeyboardLayoutParams()
{
    std::lock_guard<std::mutex> lock(keyboardLayoutParamsMutex_);
    return keyboardLayoutParams_;
}

void InputMethodPanel::SetKeyboardLayoutParams(Rosen::KeyboardLayoutParams params)
{
    std::lock_guard<std::mutex> lock(keyboardLayoutParamsMutex_);
    keyboardLayoutParams_ = std::move(params);
}

EnhancedLayoutParams InputMethodPanel::GetEnhancedLayoutParams()
{
    std::lock_guard<std::mutex> lock(enhancedLayoutParamMutex_);
    return enhancedLayoutParams_;
}

void InputMethodPanel::SetEnhancedLayoutParams(EnhancedLayoutParams params)
{
    std::lock_guard<std::mutex> lock(enhancedLayoutParamMutex_);
    enhancedLayoutParams_ = params;
}

ImmersiveEffect InputMethodPanel::LoadImmersiveEffect()
{
    std::lock_guard<std::mutex> lock(immersiveEffectMutex_);
    return immersiveEffect_;
}

void InputMethodPanel::StoreImmersiveEffect(ImmersiveEffect effect)
{
    std::lock_guard<std::mutex> lock(immersiveEffectMutex_);
    immersiveEffect_ = effect;
}

ChangeY InputMethodPanel::GetChangeY()
{
    std::lock_guard<std::mutex> lock(changeYMutex_);
    return changeY_;
}

void InputMethodPanel::SetChangeY(ChangeY changeY)
{
    std::lock_guard<std::mutex> lock(changeYMutex_);
    changeY_ = changeY;
}

bool InputMethodPanel::IsVectorsEqual(const std::vector<std::string>& vec1, const std::vector<std::string>& vec2)
{
    return vec1 == vec2;
}

int32_t InputMethodPanel::AreaInsets(SystemPanelInsets &systemPanelInsets, sptr<Rosen::Display> display)
{
    if (display == nullptr) {
        IMSA_HILOGE("display is null!");
        return ErrorCode::ERROR_NULL_POINTER;
    }
    std::lock_guard<std::mutex> lock(getInsetsMutex_);
    std::vector<SysPanelAdjust> configs;
    auto isSuccess = SysCfgParser::ParsePanelAdjust(configs);
    if (!isSuccess) {
        systemPanelInsets = { 0, 0, 0 };
        return ErrorCode::NO_ERROR;
    }
    auto displayInfo = display->GetDisplayInfo();
    if (displayInfo == nullptr) {
        IMSA_HILOGE("GetDisplayInfo failed!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    float densityDpi = displayInfo->GetDensityInCurResolution();
    if (densityDpi <= 0) {
        IMSA_HILOGE("densityDpi failed!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    bool isPortrait = true;
    auto width = displayInfo->GetWidth();
    auto height = displayInfo->GetHeight();
    IMSA_HILOGI("display getDensityDpi: %{public}f, width : %{public}d, height: %{public}d",
        densityDpi, width, height);

    if (width != height) {
        isPortrait = (width < height);
    } else {
        auto orientation = displayInfo->GetDisplayOrientation();
        IMSA_HILOGI("width equals to height, orientation: %{public}u", static_cast<uint32_t>(orientation));
        isPortrait =
            (orientation == DisplayOrientation::PORTRAIT || orientation == DisplayOrientation::PORTRAIT_INVERTED);
    }
    auto keys = GetScreenStatus(panelFlag_);
    auto styleKey = isPortrait ? std::get<1>(keys) : std::get<0>(keys);
    for (const auto &config : configs) {
        if (IsVectorsEqual(config.style, styleKey)) {
            systemPanelInsets.left = static_cast<int32_t>(config.left * densityDpi);
            systemPanelInsets.right = static_cast<int32_t>(config.right * densityDpi);
            systemPanelInsets.bottom = static_cast<int32_t>(config.bottom * densityDpi);
            return ErrorCode::NO_ERROR;
        }
    }
    systemPanelInsets = { 0, 0, 0 };
    return ErrorCode::NO_ERROR;
}

int32_t InputMethodPanel::GetSystemPanelCurrentInsets(uint64_t displayId, SystemPanelInsets &systemPanelInsets)
{
    IMSA_HILOGD("enter!!");
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr!");
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (panelType_ == PanelType::STATUS_BAR) {
        IMSA_HILOGE("invalid panel type!");
        return ErrorCode::ERROR_INVALID_PANEL_TYPE;
    }
    if (panelFlag_ == PanelFlag::FLG_CANDIDATE_COLUMN) {
        IMSA_HILOGE("panelFlag_ is candidate column");
        return ErrorCode::ERROR_INVALID_PANEL_FLAG;
    }
    if (panelFlag_ == PanelFlag::FLG_DETACHED) {
        IMSA_HILOGI("panelFlag_ is detached, return zero insets");
        systemPanelInsets = { 0, 0, 0 };
        return ErrorCode::NO_ERROR;
    }
    auto specifyDisplay = Rosen::DisplayManager::GetInstance().GetDisplayById(displayId);
    if (specifyDisplay == nullptr) {
        IMSA_HILOGE("get display info err:%{public}" PRIu64 "!", displayId);
        return ErrorCode::ERROR_INVALID_DISPLAYID;
    }
    auto primaryDisplay = Rosen::DisplayManager::GetInstance().GetPrimaryDisplaySync();
    if (primaryDisplay == nullptr) {
        IMSA_HILOGE("primaryDisplay failed!");
        systemPanelInsets = { 0, 0, 0 };
        return ErrorCode::ERROR_WINDOW_MANAGER;
    }
    if (primaryDisplay->GetId() != displayId) {
        IMSA_HILOGD("is not main display");
        systemPanelInsets = { 0, 0, 0 };
        return ErrorCode::NO_ERROR;
    }
    if (!IsNeedConfig(true)) {
        IMSA_HILOGI("is special InputType");
        systemPanelInsets = { 0, 0, 0 };
        return ErrorCode::NO_ERROR;
    }
    auto code = AreaInsets(systemPanelInsets, specifyDisplay);
    if (code != ErrorCode::NO_ERROR) {
        return code;
    }
    IMSA_HILOGD("GetSystemPanelInsets success!!");
    return ErrorCode::NO_ERROR;
}

bool InputMethodPanel::IsKeyboardRectAtBottom()
{
    auto layoutParams = GetKeyboardLayoutParams();
    return layoutParams.PortraitKeyboardRect_.height_ == layoutParams.PortraitPanelRect_.height_ &&
        layoutParams.PortraitKeyboardRect_.height_ > 0 && !isInEnhancedAdjust_.load();
}

int32_t InputMethodPanel::SetSystemPanelButtonColor(const std::string &fillColor, const std::string &backgroundColor)
{
#ifdef HIVIEWDFX_API_METRICS_EXT_ENABLE
    HISTOGRAM_BOOLEAN("imekit.inputMethodEngine.panel.setSystemPanelButtonColor", 1);
#endif
    uint32_t colorValue = 0;
    uint32_t backgroundColorValue = 0;
    if (!fillColor.empty()) {
        if (!ColorParser::Parse(fillColor, colorValue)) {
            IMSA_HILOGE("color is invalid! fillColor: %{public}s", fillColor.c_str());
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
        if (ColorParser::IsColorFullyTransparent(colorValue)) {
            IMSA_HILOGE("color is full transparent! fillColor: %{public}s", fillColor.c_str());
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
    }

    if (!backgroundColor.empty()) {
        if (!ColorParser::Parse(backgroundColor, backgroundColorValue)) {
            IMSA_HILOGE("backgroundColor is invalid! backgroundColor: %{public}s", backgroundColor.c_str());
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
        if (ColorParser::IsColorFullyTransparent(backgroundColorValue)) {
            IMSA_HILOGE("backgroundColor is full transparent! backgroundColor: %{public}s", backgroundColor.c_str());
            return ErrorCode::ERROR_PARAMETER_CHECK_FAILED;
        }
    }
    if (!isScbEnable_) {
        IMSA_HILOGW("no need to sendPrivateCommand!");
        return ErrorCode::NO_ERROR;
    }
    std::unordered_map<std::string, PrivateDataValue> privateCommand
        = { {"sys_cmd", 1}, {"functionKeyColor", fillColor}, {"functionKeyPressColor", backgroundColor}};
    int32_t ret = InputMethodAbility::GetInstance().SendPrivateCommand(privateCommand, false);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("sendPrivateCommand failed! ret: %{public}d", ret);
        return ret;
    }
    IMSA_HILOGI("SetSystemPanelButtonColor success! fillColor: %{public}s, backgroundColor: %{public}s",
        fillColor.c_str(), backgroundColor.c_str());
    return ret;
}

bool InputMethodPanel::IsKeyboardBottomElevated(PanelFlag flag)
{
    if (panelType_ != PanelType::SOFT_KEYBOARD || flag == PanelFlag::FLG_CANDIDATE_COLUMN) {
        IMSA_HILOGD("no elevation, type: %{public}d flag: %{public}d", panelType_, flag);
        return false;
    }
    if (!IsNeedConfig(true)) {
        IMSA_HILOGI("no elevation when no config");
        return false;
    }
    FullPanelAdjustInfo adjustInfo;
    auto ret = GetAdjustInfo(flag, adjustInfo);
    if (ret != ErrorCode::NO_ERROR) {
        IMSA_HILOGE("GetAdjustInfo failed: %{public}d", ret);
        return false;
    }
    int32_t bottomConfigHeight = IsDisplayPortrait() ? adjustInfo.portrait.bottom : adjustInfo.landscape.bottom;
    if (bottomConfigHeight < 0 || bottomConfigHeight == 0) {
        IMSA_HILOGD("no elevation, no bottom height");
        return false;
    }
    if (IsKeyboardRectAtBottom()) {
        IMSA_HILOGW("no elevation, keyboard bottom is aligned with the panel bottom");
        return false;
    }
    return true;
}

bool InputMethodPanel::IsFunctionButtonVisible(bool isKeyboardElevated)
{
    if (!isKeyboardElevated) {
        IMSA_HILOGD("no function button when no elevation");
        return false;
    }
    if (!IsInMainDisplay()) {
        IMSA_HILOGD("not in main display");
        return false;
    }
    if (InputMethodAbility::GetInstance().GetAttachOptions().isSimpleKeyboardEnabled &&
        InputMethodAbility::GetInstance().IsDefaultIme() &&
        !InputMethodAbility::GetInstance().GetInputAttribute().IsOneTimeCodeFlag()) {
        IMSA_HILOGD("SimpleKeyboard enabled");
        return false;
    }
    return true;
}

bool InputMethodPanel::IsNeedNotify(PanelFlag panelFlag)
{
    if (!IsShowing()) {
        IMSA_HILOGD("the keyboard is not showing");
        return false;
    }
    auto sysPanelStatus = InputMethodAbility::GetInstance().GetSysPanelStatus();
    bool tmpIsEvevated = IsKeyboardBottomElevated(panelFlag);
    if (sysPanelStatus.isPanelRaised != tmpIsEvevated ||
        sysPanelStatus.needFuncButton != IsFunctionButtonVisible(tmpIsEvevated)) {
        return true;
    }
    return false;
}

void InputMethodPanel::WaitSetUIContent()
{
    int32_t waitTime = 0;
    while (isWaitSetUiContent_ && waitTime < MAXWAITTIME) {
        std::this_thread::sleep_for(std::chrono::milliseconds(WAITTIME));
        waitTime += WAITTIME;
        IMSA_HILOGI("InputMethodPanel show pannel waitTime %{public}d.", waitTime);
    }
}

int32_t InputMethodPanel::RegisterVisibilityChangeListener()
{
    if (visibilityChangeListener_ != nullptr) {
        IMSA_HILOGD("visibilityChangeListener_ already registered.");
        return ErrorCode::NO_ERROR;
    }
    visibilityChangeListener_ = new (std::nothrow) VisibilityChangeListener([this](Rosen::WindowVisibilityState state) {
        OnVisibilityChange(state);
    });
    if (visibilityChangeListener_ == nullptr) {
        IMSA_HILOGE("failed to new VisibilityChangeListener");
        return ErrorCode::ERROR_IMA_NULLPTR;
    }
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr");
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    auto ret = window_->RegisterOcclusionStateChangeListener(visibilityChangeListener_);
    IMSA_HILOGI("register result: %{public}d", ret);
    return ret == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
}

int32_t InputMethodPanel::UnregisterVisibilityChangeListener()
{
    if (window_ == nullptr) {
        IMSA_HILOGE("window_ is nullptr");
        return ErrorCode::ERROR_OPERATE_PANEL;
    }
    auto ret = window_->UnregisterOcclusionStateChangeListener(visibilityChangeListener_);
    IMSA_HILOGI("unregister result: %{public}d", ret);
    visibilityChangeListener_ = nullptr;
    isVisible_.store(false);
    return ret == WMError::WM_OK ? ErrorCode::NO_ERROR : ErrorCode::ERROR_WINDOW_MANAGER;
}

void InputMethodPanel::OnVisibilityChange(const Rosen::WindowVisibilityState state)
{
    std::lock_guard<std::mutex> lock(panelStatusChangeMutex_);
    bool isVisible = false;
    if (state == WindowVisibilityState::WINDOW_VISIBILITY_STATE_TOTALLY_OCCUSION) {
        isVisible = false;
    } else if (state == WindowVisibilityState::WINDOW_VISIBILITY_STATE_NO_OCCLUSION ||
        state == WindowVisibilityState::WINDOW_VISIBILITY_STATE_PARTICALLY_OCCLUSION) {
        isVisible = true;
    } else {
        IMSA_HILOGE("isVisible state: %{public}d", state);
        return;
    }
    IMSA_HILOGI("isVisible: %{public}d", isVisible);
    isVisible_.store(isVisible);
    InputWindowStatus status = InputWindowStatus::HIDE;
    Rosen::Rect rect{};
    if (isVisible) {
        status = InputWindowStatus::SHOW;
        auto keyboardLayout = GetKeyboardLayoutParams();
        rect = IsDisplayPortrait() ? keyboardLayout.PortraitPanelRect_ : keyboardLayout.LandscapePanelRect_;
    }
    KeyboardPanelInfo info;
    info.isShowing_ = isVisible;
    info.rect_ = rect;
    OnPanelHeightChange(info);
    PanelStatusChangeToImc(status, rect);
}
} // namespace MiscServices
} // namespace OHOS
