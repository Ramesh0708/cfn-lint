"""
Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
SPDX-License-Identifier: MIT-0
"""

from collections import deque

import pytest

from cfnlint.jsonschema import ValidationError
from cfnlint.rules.resources.ectwo.InstanceAttachmentLimits import (
    InstanceAttachmentLimits,
)


@pytest.fixture(scope="module")
def rule():
    return InstanceAttachmentLimits()


def _enis(count):
    return [{"DeviceIndex": str(i), "SubnetId": "subnet-123"} for i in range(count)]


def _ebs_mappings(count, *, include_root=False):
    mappings = []
    if include_root:
        mappings.append({"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": 8}})
    for i in range(count):
        mappings.append({"DeviceName": f"/dev/sd{i + 1}", "Ebs": {}})
    return mappings


@pytest.mark.parametrize(
    "instance,expected",
    [
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(2),
            },
            [],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(3),
            },
            [
                ValidationError(
                    "3 network interfaces exceed the maximum of 2 "
                    "for instance type 't3.micro'",
                    path=deque(["NetworkInterfaces"]),
                )
            ],
        ),
        (
            {
                # 2 ENIs leave 26 EBS slots: implicit root + 25 data volumes
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(2),
                "BlockDeviceMappings": _ebs_mappings(25),
            },
            [],
        ),
        (
            {
                # 2 ENIs + implicit root + 26 data volumes = 29 attachments
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(2),
                "BlockDeviceMappings": _ebs_mappings(26),
            },
            [
                ValidationError(
                    "27 EBS volumes exceed the maximum of 26 "
                    "for instance type 't3.micro' with 2 network interfaces",
                    path=deque(["BlockDeviceMappings"]),
                )
            ],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "BlockDeviceMappings": _ebs_mappings(26),
            },
            [],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "BlockDeviceMappings": _ebs_mappings(27),
            },
            [
                ValidationError(
                    "28 EBS volumes exceed the maximum of 27 "
                    "for instance type 't3.micro' with 1 network interface",
                    path=deque(["BlockDeviceMappings"]),
                )
            ],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(1),
                "BlockDeviceMappings": _ebs_mappings(26, include_root=True),
            },
            [],
        ),
        (
            {
                "InstanceType": "m7i.large",
                "NetworkInterfaces": _enis(3),
                "BlockDeviceMappings": _ebs_mappings(31, include_root=True),
            },
            [],
        ),
        (
            {
                "InstanceType": "m7i.large",
                "NetworkInterfaces": _enis(3),
                "BlockDeviceMappings": _ebs_mappings(32, include_root=True),
            },
            [
                ValidationError(
                    "33 EBS volumes exceed the maximum of 32 "
                    "for instance type 'm7i.large'",
                    path=deque(["BlockDeviceMappings"]),
                )
            ],
        ),
        (
            {
                "InstanceType": {"Ref": "InstanceType"},
                "NetworkInterfaces": _enis(8),
            },
            [],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": {"Ref": "NetworkInterfaces"},
            },
            [],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(2),
                "BlockDeviceMappings": {"Ref": "Mappings"},
            },
            [],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "BlockDeviceMappings": [
                    {"DeviceName": "/dev/sdb", "Ebs": {}},
                    {"Fn::If": ["Cond", {"DeviceName": "/dev/sdc", "Ebs": {}}, {}]},
                ],
            },
            [],
        ),
        (
            {
                "InstanceType": "not.a.type",
                "NetworkInterfaces": _enis(8),
            },
            [],
        ),
        (
            {
                "ImageId": "ami-12345678",
            },
            [],
        ),
        (
            [],
            [],
        ),
        (
            {
                "InstanceType": "t2.micro",
                "NetworkInterfaces": _enis(3),
            },
            [
                ValidationError(
                    "3 network interfaces exceed the maximum of 2 "
                    "for instance type 't2.micro'",
                    path=deque(["NetworkInterfaces"]),
                )
            ],
        ),
        (
            {
                "InstanceType": "t3.micro",
                "NetworkInterfaces": _enis(2),
                "BlockDeviceMappings": [
                    {"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": 8}},
                    {"DeviceName": "/dev/sdb", "VirtualName": "ephemeral0"},
                ],
            },
            [],
        ),
        (
            {
                "InstanceType": "m5d.large",
                "NetworkInterfaces": _enis(2),
                "BlockDeviceMappings": _ebs_mappings(25),
            },
            [
                ValidationError(
                    "26 EBS volumes exceed the maximum of 25 "
                    "for instance type 'm5d.large' with 2 network interfaces",
                    path=deque(["BlockDeviceMappings"]),
                )
            ],
        ),
    ],
)
def test_instance_attachment_limits(instance, expected, rule, validator):
    errs = list(rule.validate(validator, "", instance, {}))
    assert errs == expected, f"Expected {expected} got {errs}"
