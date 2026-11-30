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
#ifndef MOCK_INPUT_METHOD_SYSTEM_ABILITY_PROXY_H
#define MOCK_INPUT_METHOD_SYSTEM_ABILITY_PROXY_H
#include <gmock/gmock.h>

#include "input_method_controller.h"
#include "input_method_system_ability_proxy.h"
namespace OHOS {
namespace MiscServices {
class MockInputMethodSystemAbilityProxy : public InputMethodSystemAbilityProxy {
public:
    MockInputMethodSystemAbilityProxy();
    static void SetImsaProxyForTest(sptr<InputMethodController> controller, sptr<IInputMethodSystemAbility> proxy);
    MOCK_METHOD3(StartInput,
        int32_t(const InputClientInfoInner &, std::vector<sptr<IRemoteObject>> &, std::vector<BindImeInfo> &));
    MOCK_METHOD3(ReleaseInput, int32_t(const sptr<IInputClient> &, uint32_t, int32_t));
    MOCK_METHOD2(ShowCurrentInputDeprecated, int32_t(uint32_t, bool));
    MOCK_METHOD2(ShowCurrentInput, int32_t(uint32_t, bool));
    MOCK_METHOD3(ShowCurrentInput, int32_t(uint64_t, uint32_t, bool));
    MOCK_METHOD5(ShowInput, int32_t(const sptr<IInputClient> &, uint32_t, uint32_t, int32_t, bool));
    MOCK_METHOD1(HideCurrentInputDeprecated, int32_t(uint32_t));
    MOCK_METHOD2(GetCurrentInputMethodSubtype, int32_t(SubProperty &, int32_t));
    MOCK_METHOD3(GetDefaultInputMethod, int32_t(Property &, bool, int32_t));
    MOCK_METHOD2(BindImeMirror, int32_t(const sptr<IInputMethodCore> &, const sptr<IRemoteObject> &));
    MOCK_METHOD0(UnbindImeMirror, int32_t());
    MOCK_METHOD1(RequestSystemInputCapability, int32_t(int32_t));
    MOCK_METHOD2(GetCurrentInputMethod, int32_t(int32_t, Property &));
    MOCK_METHOD1(ExecTextInteraction, int32_t(const std::string &));
    MOCK_METHOD2(InjectText, int32_t(uint32_t, const std::string &));
};
} // namespace MiscServices
} // namespace OHOS
#endif // MOCK_INPUT_METHOD_SYSTEM_ABILITY_PROXY_H
