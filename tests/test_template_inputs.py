"""Template inputs of an existing-environment deployment.

* ``storage.yaml`` reads ``FsxAdminPassword`` only when it creates the file system.
* ``network.yaml`` places its subnets inside ``VpcCidr`` instead of at fixed 10.0.x.0/24.
"""

from __future__ import annotations

import ipaddress

import pytest

from tests.cfn_helpers import ROOT, find_refs, load_template

STORAGE = ROOT / "templates" / "storage.yaml"
NETWORK = ROOT / "templates" / "network.yaml"


# ---------------------------------------------------------------------------
# storage.yaml: FsxAdminPassword
# ---------------------------------------------------------------------------
class TestFsxAdminPasswordIsOnlyForANewFileSystem:
    """Why a placeholder is safe for an existing file system, and why the parameter stays required.

    `aws cloudformation deploy` creates a change set, and CloudFormation evaluates `Rules` at
    create-stack, not at create-change-set (the note above `Rules` in main.yaml records the
    measurement). A `Default: ''` plus a Rule would therefore let a deploy of a new file
    system start without a password. The parameter stays required; the placeholder below is
    what an existing-file-system deployment passes.
    """

    @pytest.fixture
    def template(self) -> dict:
        return load_template(STORAGE)

    def test_the_parameter_is_required_and_never_echoed(self, template: dict) -> None:
        spec = template["Parameters"]["FsxAdminPassword"]
        assert spec["NoEcho"] is True
        assert "Default" not in spec

    def test_only_resources_of_a_new_file_system_read_it(self, template: dict) -> None:
        readers = {name: res for name, res in template["Resources"].items() if find_refs(res, "FsxAdminPassword")}
        assert readers, "no resource reads FsxAdminPassword any more; delete the parameter"
        assert {name: res.get("Condition") for name, res in readers.items()} == {
            name: "CreateNewFileSystem" for name in readers
        }
        assert template["Conditions"]["CreateNewFileSystem"] == {"Equals": [{"Ref": "UseExistingFileSystem"}, "false"]}

    def test_the_description_tells_an_existing_file_system_user_to_pass_a_placeholder(self, template: dict) -> None:
        description = template["Parameters"]["FsxAdminPassword"]["Description"].lower()
        assert "placeholder" in description
        assert "secrets manager" in description


# ---------------------------------------------------------------------------
# network.yaml: subnet CIDRs
# ---------------------------------------------------------------------------
def _evaluate(node: object, vpc_cidr: str) -> object:
    """Evaluate the subset of intrinsics the subnet CidrBlock properties use."""
    if isinstance(node, (str, int)):
        return node
    assert isinstance(node, dict) and len(node) == 1, node
    ((function, argument),) = node.items()
    if function == "Ref":
        assert argument == "VpcCidr", f"a subnet CidrBlock may only depend on VpcCidr, not {argument}"
        return vpc_cidr
    if function == "Select":
        index, source = argument
        return _evaluate(source, vpc_cidr)[int(_evaluate(index, vpc_cidr))]  # type: ignore[index]
    if function == "Cidr":
        block, count, bits = (_evaluate(part, vpc_cidr) for part in argument)
        blocks = list(ipaddress.ip_network(block).subnets(new_prefix=32 - int(bits)))
        if int(count) > len(blocks):
            raise ValueError(
                f"Fn::Cidr asks for {count} blocks of /{32 - int(bits)} from {block}, which holds {len(blocks)}"
            )
        return [str(b) for b in blocks[: int(count)]]
    raise AssertionError(f"unsupported function {function}")


def _subnets(template: dict) -> dict[str, dict]:
    return {n: r for n, r in template["Resources"].items() if r["Type"] == "AWS::EC2::Subnet"}


def _cidr(subnet: dict, vpc_cidr: str) -> str:
    return str(_evaluate(subnet["Properties"]["CidrBlock"], vpc_cidr))


# What the template wrote out before the CIDRs followed VpcCidr, for the default 10.0.0.0/16.
DEFAULT_VPC_CIDR_SUBNETS = {
    "SubnetPublic1": "10.0.254.0/24",
    "SubnetFsx1": "10.0.1.0/24",
    "SubnetFsx2": "10.0.2.0/24",
    "SubnetSecurity1": "10.0.3.0/24",
    "SubnetSecurity2": "10.0.4.0/24",
    "SubnetCompute1": "10.0.5.0/24",
    "SubnetCompute2": "10.0.6.0/24",
}


class TestSubnetCidrsFollowVpcCidr:
    @pytest.fixture
    def template(self) -> dict:
        return load_template(NETWORK)

    def test_no_subnet_has_a_fixed_cidr(self, template: dict) -> None:
        fixed = [n for n, r in _subnets(template).items() if isinstance(r["Properties"]["CidrBlock"], str)]
        assert fixed == []

    def test_the_default_vpc_cidr_gives_the_same_subnets_as_before(self, template: dict) -> None:
        default = template["Parameters"]["VpcCidr"]["Default"]
        assert default == "10.0.0.0/16"
        assert {n: _cidr(r, default) for n, r in _subnets(template).items()} == DEFAULT_VPC_CIDR_SUBNETS

    @pytest.mark.parametrize("vpc_cidr", ["192.168.0.0/16"])
    def test_another_vpc_cidr_gives_subnets_inside_it_that_do_not_overlap(self, template: dict, vpc_cidr: str) -> None:
        network = ipaddress.ip_network(vpc_cidr)
        subnets = {n: ipaddress.ip_network(_cidr(r, vpc_cidr)) for n, r in _subnets(template).items()}
        assert all(s.subnet_of(network) for s in subnets.values()), subnets
        assert len(set(subnets.values())) == len(subnets)
        assert not [(a, b) for a in subnets.values() for b in subnets.values() if a != b and a.overlaps(b)]

    def test_another_vpc_cidr_moves_every_subnet_to_the_same_blocks_of_that_range(self, template: dict) -> None:
        moved = {n: _cidr(r, "192.168.0.0/16") for n, r in _subnets(template).items()}
        assert moved == {n: cidr.replace("10.0.", "192.168.") for n, cidr in DEFAULT_VPC_CIDR_SUBNETS.items()}

    def test_a_smaller_vpc_that_held_the_old_subnets_still_holds_them(self, template: dict) -> None:
        """10.0.0.0/20 contains 10.0.1.0/24 to 10.0.6.0/24, so it worked before and must keep working.

        The public subnet (NAT Gateway only) sat outside such a VPC before and still needs a /16.
        """
        network = ipaddress.ip_network("10.0.0.0/20")
        for name, subnet in _subnets(template).items():
            if name == "SubnetPublic1":
                continue
            assert ipaddress.ip_network(_cidr(subnet, "10.0.0.0/20")).subnet_of(network)
            assert _cidr(subnet, "10.0.0.0/20") == DEFAULT_VPC_CIDR_SUBNETS[name]

    def test_the_subnets_are_all_covered_by_the_default_expectations(self, template: dict) -> None:
        assert sorted(_subnets(template)) == sorted(DEFAULT_VPC_CIDR_SUBNETS)
