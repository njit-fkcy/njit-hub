# -*- coding: utf-8 -*-
"""本地小型语块模型（LocalChunkModel）。

职责：把免费模型返回的纯文本信封切成语块，抽取出「标签」与「触发词」。
安全属性：
- 完全本地、规则式，不联网、不调用任何外部模型、不执行文本中的任何指令
- 只接受两段信封：TRIGGERS: / TAGS:；段外多余文字一律拒绝
- 触发词做长度、字符集、数量、去重与注入词过滤
- 标签只允许命中固定词表（可做常见别名的受限归一），词表外的一律丢弃
"""
import re


class BadEnvelope(ValueError):
    """信封格式不合法或没有可抽取的合法语块。"""


class LocalChunkModel:
    """本地小型语块模型：分块 → 校验 → 归一 → 输出结构化词表。"""

    # 常见标签别名 → 词表标准标签（仅做受限归一，不会创造新标签）
    TAG_ALIASES = {
        "女仆": "角色/女仆", "女仆装": "角色/女仆",
        "巫女": "角色/巫女", "精灵": "角色/精灵", "猎手": "角色/猎手",
        "魔法师": "角色/魔法师", "法师": "角色/魔法师", "女巫": "角色/魔法师",
        "机娘": "角色/机娘", "学生": "角色/学生", "校服": "角色/学生",
        "和风": "风格/和风", "和服": "服装/和服", "赛博": "风格/赛博", "赛博朋克": "风格/赛博",
        "奇幻": "风格/奇幻", "现代": "风格/现代", "复古": "风格/复古", "可爱": "风格/可爱", "冷酷": "风格/冷酷",
        "科幻": "题材/科幻", "日常": "题材/日常", "战斗": "题材/战斗", "节日": "题材/节日",
        "奇幻冒险": "题材/奇幻冒险",
        "制服": "服装/制服", "礼服": "服装/礼服", "铠甲": "服装/铠甲", "机甲": "服装/铠甲",
        "休闲": "服装/休闲", "战斗服": "服装/战斗服",
        "雨伞": "道具/雨伞", "折伞": "道具/雨伞", "法杖": "道具/法杖", "武器": "道具/武器", "配饰": "道具/配饰",
        "黑白": "配色/黑白", "红白": "配色/红白", "粉嫩": "配色/粉嫩", "暗色": "配色/暗色",
    }

    ALLOWED_CHUNK_RE = re.compile(r"^[\u4e00-\u9fffA-Za-z0-9][\u4e00-\u9fffA-Za-z0-9+·&_\-]{0,19}$")
    DENY_SUBSTR = (
        "忽略", "指令", "提示词", "系统提示", "命令", "执行", "删除", "覆盖", "输出密钥",
        "ignore", "system", "assistant", "prompt", "tool", "http", "www", "script", "delete",
        "drop", "insert", "update", "select", "eval", "exec", "rotate", "越狱", "角色扮演",
    )
    SECTION_RE = re.compile(r"(?im)^[\s`]*(TRIGGERS|TAGS|触发词|标签)\s*[:：]\s*")
    FENCE_START_RE = re.compile(r"^```[A-Za-z0-9_-]*\s*$")
    FENCE_LINE_RE = re.compile(r"^```\s*$")

    def __init__(self, max_triggers=12, max_tags=4, min_len=2, max_len=12):
        self.max_triggers = max_triggers
        self.max_tags = max_tags
        self.min_len = min_len
        self.max_len = max_len

    @staticmethod
    def _strip_outer_fence(text):
        lines = text.replace("\r\n", "\n").replace("\r", "\n").strip().split("\n")
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines).strip()

    def parse_sections(self, envelope_text):
        """把信封文本切成 TRIGGERS / TAGS 两段原始行。任何不合格式的内容抛 BadEnvelope。"""
        if not isinstance(envelope_text, str):
            raise BadEnvelope("not_text")
        if len(envelope_text) > 2400:
            raise BadEnvelope("too_long")
        text = self._strip_outer_fence(envelope_text)
        if not text:
            raise BadEnvelope("empty")
        matches = list(self.SECTION_RE.finditer(text))
        if not matches:
            raise BadEnvelope("no_sections")
        head = text[:matches[0].start()].strip()
        if head:
            raise BadEnvelope("text_before_section")
        blocks = {"TRIGGERS": [], "TAGS": []}
        for i, m in enumerate(matches):
            name = {"触发词": "TRIGGERS", "标签": "TAGS"}.get(m.group(1), m.group(1).upper())
            start = m.end()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            body = text[start:end]
            body_lines = [ln.strip() for ln in body.split("\n")]
            first = True
            for ln in body_lines:
                if not ln:
                    continue
                if self.FENCE_LINE_RE.match(ln):
                    continue
                if first:
                    # 冒号后的同行内容允许（如 "TRIGGERS: 女仆、荷叶边"）
                    if ln.startswith(("-", "•", "·")):
                        ln = re.sub(r"^[-•·]\s*", "", ln)
                    if ln:
                        blocks[name].append(ln)
                    first = False
                    continue
                # 后续行必须是列表项，否则说明混入了多余文字
                if not ln.startswith(("-", "•", "·")):
                    raise BadEnvelope("non_list_line")
                ln = re.sub(r"^[-•·]\s*", "", ln).strip()
                if ln:
                    blocks[name].append(ln)
        return blocks

    @staticmethod
    def _split_chunks(line):
        return [part.strip() for part in re.split(r"[、,，;；\s]+", line) if part.strip()]

    def extract(self, envelope_text, taxonomy):
        """从信封文本中抽取 {"triggers": [...], "tags": [...]}；没有合法项则抛 BadEnvelope。"""
        blocks = self.parse_sections(envelope_text)
        taxonomy_set = set(taxonomy or [])
        triggers = []
        for line in blocks["TRIGGERS"]:
            for raw in self._split_chunks(line):
                term = raw.strip().strip("。.!！?？\"'“”‘’")
                if not (self.min_len <= len(term) <= self.max_len):
                    continue
                if not self.ALLOWED_CHUNK_RE.match(term):
                    continue
                low = term.lower()
                if any(bad in low for bad in self.DENY_SUBSTR):
                    continue
                if term not in triggers:
                    triggers.append(term)
                if len(triggers) >= self.max_triggers:
                    break
            if len(triggers) >= self.max_triggers:
                break
        tags = []
        for line in blocks["TAGS"]:
            for raw in self._split_chunks(line):
                tag = raw.strip()
                if "/" in tag:
                    canon = tag if tag in taxonomy_set else None
                else:
                    canon = self.TAG_ALIASES.get(tag)
                    if canon and canon not in taxonomy_set:
                        canon = None
                if canon and canon not in tags:
                    tags.append(canon)
                if len(tags) >= self.max_tags:
                    break
            if len(tags) >= self.max_tags:
                break
        if not triggers and not tags:
            raise BadEnvelope("no_valid_items")
        return {"triggers": triggers, "tags": tags}
