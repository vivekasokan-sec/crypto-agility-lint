"""YAML loading that refuses anchors. Alias expansion is a local denial of service."""

from dataclasses import dataclass

import yaml


class AliasRejectingLoader(yaml.SafeLoader):
    """SafeLoader that errors on anchors and aliases instead of expanding them."""

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are disabled")
        node = super().compose_node(parent, index)
        if node is None:
            raise yaml.YAMLError("YAML parser returned an unexpected node")
        return node


@dataclass(frozen=True, slots=True)
class YNode:
    line: int
    value: dict[str, "YNode"] | list["YNode"] | str | int | float | bool | None


def load_tree(text: str) -> YNode | None:
    loader = AliasRejectingLoader(text)
    try:
        node = loader.get_single_node()
    finally:
        loader.dispose()
    if node is None:
        return None
    if not isinstance(node, yaml.Node):
        raise yaml.YAMLError("YAML parser returned an unexpected node")
    return _convert(node)


def load_object(text: str) -> object:
    """Load a config document. Callers must narrow the result with isinstance."""

    loader = AliasRejectingLoader(text)
    try:
        document = loader.get_single_data()
    finally:
        loader.dispose()
    return document


def _convert(node: yaml.Node) -> YNode:
    line = node.start_mark.line + 1
    if isinstance(node, yaml.ScalarNode):
        return YNode(line, _scalar(node))
    if isinstance(node, yaml.SequenceNode):
        return YNode(line, [_convert(child) for child in node.value])
    if isinstance(node, yaml.MappingNode):
        mapping: dict[str, YNode] = {}
        for key_node, value_node in node.value:
            key = _convert(key_node).value
            if isinstance(key, str):
                mapping[key] = _convert(value_node)
        return YNode(line, mapping)
    return YNode(line, None)


def _scalar(node: yaml.ScalarNode) -> str | int | float | bool | None:
    raw = str(node.value)
    if node.tag == "tag:yaml.org,2002:int":
        try:
            return int(raw)
        except ValueError:
            return raw
    if node.tag == "tag:yaml.org,2002:float":
        try:
            return float(raw)
        except ValueError:
            return raw
    if node.tag == "tag:yaml.org,2002:bool":
        return raw.lower() in {"true", "yes", "on"}
    if node.tag == "tag:yaml.org,2002:null":
        return None
    return raw
