"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from __future__ import annotations

from typing import Any

import cfnlint.data.schemas.extensions.aws_ec2_instance
from cfnlint.helpers import load_resource
from cfnlint.jsonschema import ValidationError, ValidationResult, Validator
from cfnlint.rules.jsonschema.CfnLintKeyword import CfnLintKeyword

# Common AMI root device names. A mapping for one of these already includes
# the root volume, so the rule does not add a second implicit root.
_ROOT_DEVICE_NAMES = frozenset(
    {
        "/dev/sda",
        "/dev/sda1",
        "/dev/xvda",
        "/dev/xvda1",
        "sda",
        "sda1",
        "xvda",
        "xvda1",
    }
)

_LIMITS = load_resource(
    cfnlint.data.schemas.extensions.aws_ec2_instance,
    filename="instancetype_attachment_limits.json",
).get("instanceTypes", {})


class InstanceAttachmentLimits(CfnLintKeyword):
    id = "E3734"
    shortdesc = "EC2 instance attachments exceed the instance type limits"
    description = (
        "Checks literal InstanceType values on AWS::EC2::Instance and "
        "AWS::EC2::LaunchTemplate against per-type network interface and "
        "EBS volume attachment limits. Nitro types with a shared limit "
        "count extra network interfaces against the EBS volume allowance."
    )
    source_url = (
        "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/volume_limits.html"
    )
    tags = ["resources", "ec2"]

    def __init__(self) -> None:
        super().__init__(
            keywords=[
                "Resources/AWS::EC2::Instance/Properties",
                ("Resources/AWS::EC2::LaunchTemplate/Properties/LaunchTemplateData"),
            ]
        )

    def validate(
        self, validator: Validator, _: Any, instance: Any, schema: dict[str, Any]
    ) -> ValidationResult:
        if not isinstance(instance, dict):
            return

        instance_type = instance.get("InstanceType")
        if not isinstance(instance_type, str):
            return

        limits = _LIMITS.get(instance_type)
        if not isinstance(limits, dict):
            return

        eni_count = self._network_interface_count(instance.get("NetworkInterfaces"))
        max_enis = limits.get("maximumNetworkInterfaces")
        if (
            isinstance(max_enis, int)
            and isinstance(eni_count, int)
            and instance.get("NetworkInterfaces") is not None
            and eni_count > max_enis
        ):
            yield ValidationError(
                f"{eni_count} network interfaces exceed the maximum of "
                f"{max_enis} for instance type {instance_type!r}",
                path=["NetworkInterfaces"],
            )

        max_ebs = limits.get("maximumEbsAttachments")
        if not isinstance(max_ebs, int):
            return

        ebs_count = self._ebs_volume_count(instance.get("BlockDeviceMappings"))
        if ebs_count is None:
            return

        allowed = max_ebs
        limit_type = limits.get("attachmentLimitType")
        hypervisor = limits.get("hypervisor")
        if limit_type == "shared" and hypervisor != "xen":
            # Unknown ENI counts skip the shared check rather than guessing
            if eni_count is None:
                return
            allowed = max_ebs - max(0, eni_count - 1)

        if ebs_count > allowed:
            extra = ""
            if limit_type == "shared" and hypervisor != "xen" and eni_count:
                extra = (
                    f" with {eni_count} network interface"
                    f"{'' if eni_count == 1 else 's'}"
                )
            path = (
                ["BlockDeviceMappings"]
                if "BlockDeviceMappings" in instance
                else ["InstanceType"]
            )
            yield ValidationError(
                f"{ebs_count} EBS volumes exceed the maximum of {allowed} "
                f"for instance type {instance_type!r}{extra}",
                path=path,
            )

    def _network_interface_count(self, network_interfaces: Any) -> int | None:
        if network_interfaces is None:
            return 1
        if not isinstance(network_interfaces, list):
            return None
        for item in network_interfaces:
            if not isinstance(item, dict):
                return None
        return len(network_interfaces) if network_interfaces else 1

    def _ebs_volume_count(self, mappings: Any) -> int | None:
        if mappings is None:
            return 1
        if not isinstance(mappings, list):
            return None

        count = 0
        saw_root = False
        for mapping in mappings:
            if not isinstance(mapping, dict):
                return None

            device_name = mapping.get("DeviceName")
            if device_name is not None and not isinstance(device_name, str):
                return None
            if (
                isinstance(device_name, str)
                and device_name.lower() in _ROOT_DEVICE_NAMES
            ):
                saw_root = True

            if "Ebs" in mapping:
                # A volume is still attached when Ebs is a function or object
                count += 1
                continue
            if "VirtualName" in mapping or "NoDevice" in mapping:
                continue
            # DeviceName alone is ambiguous; stay silent
            return None

        if not saw_root:
            count += 1
        return count
