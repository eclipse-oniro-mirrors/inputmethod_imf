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

#ifndef TEST_FUZZTEST_INPUT_METHOD_ABILITY_PTT_FUZZER_H
#define TEST_FUZZTEST_INPUT_METHOD_ABILITY_PTT_FUZZER_H

#include <cstddef>
#include <cstdint>

#include "fuzzer/FuzzedDataProvider.h"

#define FUZZ_PROJECT_NAME "inputmethodabilityptt_fuzzer"

namespace OHOS {
constexpr size_t THRESHOLD = 4;

void FuzzInputMethodAbilityPtt(FuzzedDataProvider &provider);
} // namespace OHOS

#endif // TEST_FUZZTEST_INPUT_METHOD_ABILITY_PTT_FUZZER_H
