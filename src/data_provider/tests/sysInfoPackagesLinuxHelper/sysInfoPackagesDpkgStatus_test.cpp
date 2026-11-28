/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include "packages/packageLinuxParserHelper.h"
#include "gtest/gtest.h"

namespace
{
    nlohmann::json parseWithStatus(const std::string& status)
    {
        return PackageLinuxHelper::parseDpkg({"Package: libc-bin", "Version: 2.36-9",
                                              "Architecture: amd64", "Status: " + status});
    }
}

TEST(DpkgPackageStatusTest, KeepsPackageInInventoryWhileTriggersAreDeferred)
{
    const auto installed = parseWithStatus("install ok installed");
    ASSERT_FALSE(installed.empty());

    for (const auto* status : {"install ok triggers-pending", "install ok triggers-awaited",
                               "hold ok triggers-pending", "hold ok triggers-awaited"})
    {
        EXPECT_EQ(installed, parseWithStatus(status)) << status;
    }
}

TEST(DpkgPackageStatusTest, SkipsIncompletePackagesAndPackagesRequiringReinstallation)
{
    for (const auto* status : {"install ok not-installed", "install ok config-files",
                               "install ok half-installed", "install ok unpacked", "install ok half-configured",
                               "install reinstreq installed", "install reinstreq triggers-pending",
                               "install reinstreq triggers-awaited"})
    {
        EXPECT_TRUE(parseWithStatus(status).empty()) << status;
    }
}
