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

#include "pttsettingsmanager_fuzzer.h"

#include <cstdint>
#include <cstdlib>
#include <string>

#include "ptt_settings_manager.h"
#include "settings_data_utils.h"

namespace OHOS {
namespace MiscServices {
namespace {
struct SettingResponse {
    int32_t result;
    std::string value;
};

SettingResponse g_settingResponse { ErrorCode::NO_ERROR, "" };

void CheckSetting(int32_t userId, bool expected)
{
    if (PttSettingsManager::IsEnabled(userId) != expected) {
        std::abort();
    }
}
} // namespace

SettingsDataUtils &SettingsDataUtils::GetInstance()
{
    static SettingsDataUtils instance;
    return instance;
}

SettingsDataUtils::~SettingsDataUtils() = default;

int32_t SettingsDataUtils::GetStringValue(const std::string &uri, const std::string &key, std::string &value)
{
    if (uri != SETTING_URI_PROXY || key != KBD_PUSH_TO_TALK_SWITCH) {
        return ErrorCode::ERROR_KEYWORD_NOT_FOUND;
    }
    value = g_settingResponse.value;
    return g_settingResponse.result;
}
} // namespace MiscServices

void FuzzPttSettingsManager(FuzzedDataProvider &provider)
{
    using namespace MiscServices;
    constexpr size_t maxSettingLength = 32;
    const int32_t userId = provider.ConsumeIntegralInRange<int32_t>(0, INT32_MAX);
    const int32_t invalidUserId = provider.ConsumeIntegralInRange<int32_t>(INT32_MIN, -1);

    g_settingResponse = { ErrorCode::NO_ERROR, "true" };
    CheckSetting(userId, true);
    CheckSetting(invalidUserId, false);
    g_settingResponse = { ErrorCode::NO_ERROR, "false" };
    CheckSetting(userId, false);
    g_settingResponse = { ErrorCode::ERROR_KEYWORD_NOT_FOUND, "true" };
    CheckSetting(userId, false);
    g_settingResponse = { ErrorCode::NO_ERROR, provider.ConsumeRandomLengthString(maxSettingLength) };
    CheckSetting(userId, g_settingResponse.value == "true");
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < OHOS::THRESHOLD) {
        return 0;
    }
    FuzzedDataProvider provider(data, size);
    OHOS::FuzzPttSettingsManager(provider);
    return 0;
}
