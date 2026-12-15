// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

import { beforeEach, describe, expect, it, vi } from "vitest";

import config from "@/aws-exports";
import passwordPolicy from "@/services/passwordPolicy";
import { DEFAULT_COMPLEXITY } from "@/utils/passwordComplexity";

import { resetPasswordComplexityCache, usePasswordComplexity } from "./usePasswordComplexity";

vi.mock("@/aws-exports", () => ({ default: { isEnterprise: "false", isCloud: "false" } }));
vi.mock("@/services/passwordPolicy", () => ({ default: { getComplexity: vi.fn() } }));
vi.mock("@/composables/usePasswordReset", () => ({ remediationOrg: () => "default" }));
vi.mock("@/types/i18n", () => ({ useI18nTyped: () => ({ t: (key: string) => key }) }));
vi.mock("vuex", async (original) => ({ ...(await original<object>()), useStore: () => ({}) }));

describe("usePasswordComplexity", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetPasswordComplexityCache();
    (config as any).isEnterprise = "false";
    (config as any).isCloud = "false";
  });

  it("never calls the enterprise-only route in OSS, and uses the default rules", async () => {
    const { load, complexity, error } = usePasswordComplexity();
    await load();

    expect(passwordPolicy.getComplexity).not.toHaveBeenCalled();
    expect(complexity.value).toEqual(DEFAULT_COMPLEXITY);
    expect(error.value).toBe(false);
  });

  it.each(["isEnterprise", "isCloud"])("reads the policy when %s is on", async (flag) => {
    (config as any)[flag] = "true";
    const policy = { ...DEFAULT_COMPLEXITY, min_length: 20 };
    vi.mocked(passwordPolicy.getComplexity).mockResolvedValue({ data: policy } as any);

    const { load, complexity } = usePasswordComplexity();
    await load();

    expect(passwordPolicy.getComplexity).toHaveBeenCalledWith("default");
    expect(complexity.value).toEqual(policy);
  });
});
