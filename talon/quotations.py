# -*- coding: utf-8 -*-

"""
The module's functions operate on message bodies trying to extract
original messages (without quoted messages)
"""

from __future__ import absolute_import, annotations

import logging
from copy import deepcopy
from typing import TYPE_CHECKING, cast

import regex as re
from lxml import etree, html
from lxml.etree import _Element

from talon import html_quotations
from talon.utils import (get_delimiter, html_document_fromstring,
                         html_nesting_depth, html_tree_to_text)

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import Protocol

    class _XPathContext(Protocol):
        """The context lxml passes to XPath extension functions."""

        @property
        def context_node(self) -> _Element: ...

log = logging.getLogger(__name__)


RE_FWD = re.compile(r"^[-]+[ ]*Forwarded message[ ]*[-]+\s*$", re.I | re.M)

# Beginning of the line
_ON = r'|'.join((
    # English
    'On',
    # French
    'Le',
    # Polish
    'W dniu',
    # Dutch
    'Op',
    # German
    'Am',
    # Portuguese
    'Em',
    # Norwegian
    u'På',
    # Swedish, Danish
    'Den',
    # Vietnamese
    u'Vào',
))
# Date and sender separator
_SEPARATOR = r'|'.join((
    # most languages separate date and sender address by comma
    ',',
    # polish date and sender address separator
    u'użytkownik'
))
# Ending of the line
_WROTE = r'|'.join((
    # English
    'wrote', 'sent',
    # French
    u'a écrit',
    # Polish
    u'napisał',
    # Dutch
    'schreef','verzond','geschreven',
    # German
    'schrieb',
    # Portuguese
    'escreveu',
    # Norwegian, Swedish
    'skrev',
    # Vietnamese
    u'đã viết',
))
# The verb must end the header, not occur inside a sentence.
_WROTE_END = r'\b({0})(?:[^\S\r\n]*[:：]-*|-*[^\S\r\n]*(?=\r?\n|$))'.format(_WROTE)
RE_ON_DATE_SMB_WROTE = re.compile(
    # The first separator is enough: what follows can contain the others.
    r'((?<!-)-*+[>]?[ ]?({0})[ ](?>.{{0,1000}}?({1}))'
    # A wrapped header cannot continue across a blank line or a new header.
    r'(.{{0,1000}}\n(?![ \t\r]*\n|[- >]*(?:{0})[ ].*(?:{1}))){{0,2}}'
    r'.{{0,1000}}{2})'.format(_ON, _SEPARATOR, _WROTE_END))
RE_ON = re.compile(r'(?<!-)-*+[>]?[ ]?(?:{0})[ ]'.format(_ON))
RE_WROTE_END = re.compile(_WROTE_END)
# Special case for languages where text is translated like this: 'on {date} wrote {somebody}:'
RE_ON_DATE_WROTE_SMB = re.compile(
    r'(-*[>]?[ ]?({0})[ ](.*\n){{0,2}}.*({1}).*:)'.format(
        # Beginning of the line
        r'|'.join((
        	'Op',
        	#German
        	'Am'
        )),
        # Ending of the line
        r'|'.join((
            # Dutch
            'schreef','verzond','geschreven',
            # German
            'schrieb'
        ))
    )
    )

RE_QUOTATION = re.compile(
    r"""
    (
        # quotation border: splitter line or a number of quotation marker lines
        (?:
            s
            |
            (?:me*){2,}
        )

        # quotation lines could be marked as splitter or text, etc.
        .*

        # but we expect it to end with a quotation marker line
        me*
    )

    # after quotations should be text only or nothing at all
    [te]*$
    """, re.VERBOSE)

RE_EMPTY_QUOTATION = re.compile(
    r"""
    (
        # quotation border: splitter line or a number of quotation marker lines
        (?:
            (?:se*)+
            |
            (?:me*){2,}
        )
    )
    e*
    """, re.VERBOSE)

# The end of a message with inline replies: quotation marker lines only, after a
# splitter line or at least three of them.
RE_REST_OF_QUOTATION = re.compile(r'(?<=t)e*((?:(?:se*)+(?:me*)+|(?:me*){3,}))$')

# ------Original Message------ or ---- Reply Message ----
# With variations in other languages.
RE_ORIGINAL_MESSAGE = re.compile(r'[\s]*[-]+[ ]*({})[ ]*[-]+'.format(
    r'|'.join((
        # English
        'Original Message', 'Reply Message',
        # French
        'Message original',
        # German
        u'Ursprüngliche Nachricht', 'Antwort Nachricht',
        # Danish
        'Oprindelig meddelelse', 'Originalmeddelande',
        # Swedish
        'Ursprungligt meddelande',
        # Spanish
        'Mensaje original',
        # French, older Outlook
        "Message d['’]origine",
        # Italian
        'Messaggio originale',
        # Dutch
        'Oorspronkelijk bericht',
        # Portuguese
        'Mensagem original',
    ))), re.I)

# "From" in different languages.
_SENDER_HEADERS = r'|'.join((
    'From', 'Van', 'De', 'Von', 'Fra', u'Från', 'Da',
))
_HEADERS = r'|'.join((
    _SENDER_HEADERS,
    # "Date" in different languages.
    'Date', '[S]ent', 'Datum', u'Envoyé', 'Skickat', 'Sendt', 'Gesendet',
    'Enviado', 'Enviado el', 'Enviada', 'Enviada em', 'Fecha', 'Inviato', 'Verzonden',
    # "Subject" in different languages.
    'Subject', 'Betreff', 'Objet', 'Emne', u'Ämne',
    'Asunto', 'Assunto', 'Oggetto', 'Onderwerp',
    # "To" in different languages.
    'To', 'An', 'Til', u'À', 'Till', 'Para', 'Aan',
))
# One header, wrapped on two lines at most.
_HEADER_LINE = r'(?:(?:_+\r?\n)?[\s]*:?[*]?(?:{})[\s]?:(?:[^\n$]+\n){{1,2}})'.format(
    _HEADERS)
# Two headers or more. One of them is the sender or has an e-mail address: a
# letter can start with "To:" and "Subject:" too.
RE_FROM_COLON_OR_DATE_COLON = re.compile(
    r'(?={0}*?(?:_+\r?\n)?[\s]*:?[*]?'
    r'(?:(?:{1})[\s]?:|(?:{2})[\s]?:[^\n]*[^\s@]@[^\s@])){0}{{2,}}'.format(
        _HEADER_LINE, _SENDER_HEADERS, _HEADERS),
    re.I | re.M)

# ---- John Smith wrote ----
RE_ANDROID_WROTE = re.compile(r'[\s]*[-].*({})[ ]*[-]+'.format(
    r'|'.join((
        # English
        'wrote',
    ))), re.I)

# Support polymail.io reply format
# On Tue, Apr 11, 2017 at 10:07 PM John Smith
#
# <
# mailto:John Smith <johnsmith@gmail.com>
# > wrote:
RE_POLYMAIL = re.compile(r'On.*\s{2}<\smailto:.*\s> wrote:', re.I)

# 23 лист. 2015 р. 09:18 "John Smith" <john@example.com> пише:
RE_UKRAINIAN_WROTE = re.compile(
    r'^[> ]*(?:[^\W\d_]{2,4},[ ]+)?\d{1,2}[ ]+[^\W\d_]+\.?[ ]+'
    r'\d{4}[ ]+р\.[ ]+(?:о[ ]+)?\d{1,2}:\d{2}(?:[ ]+\S+)?[ ]+'
    r'.+<[^<>\s]+@[^<>\s]+>[ ]+пише:[ ]*$',
    re.I | re.M,
)

# Spanish: El mar, 5 mar 2024 a las 10:00, John Smith (<john@example.com>) escribió:
# Italian: Il giorno mar 5 mar 2024 alle ore 10:00 John Smith <john@example.com> ha scritto:
# The header has a digit on its first line, ends with a colon and is wrapped
# on three lines at most.
RE_SPANISH_ITALIAN_WROTE = re.compile(
    r'[> ]*(?:El[ ](?=.*\d)(?:.*\n(?![> ]*$)){0,2}?.*\bescribió'
    r'|Il[ ](?=.*\d)(?:.*\n(?![> ]*$)){0,2}?.*\bha[ ]scritto)[ ]*:[ ]*$',
    re.M,
)

# Swedish, Danish, Norwegian: Den tis 5 mars 2024 kl 10:00 skrev John <john@example.com>:
# Apple Mail and Norwegian Gmail leave "Den" out.
RE_NORDIC_WROTE = re.compile(
    r'[> ]*(?:Den[ ])?.{0,30}\b\d{4}[ ,]{0,2}kl\.?[ ]\d{1,2}[:.]\d{2},?[ ]skrev[ ]'
    r'(?:.*\n(?![> ]*$)){0,2}?.*:[ ]*$',
    re.M,
)

# On 5 Mar 2024 at 10:00 John Smith wrote:
RE_ENGLISH_WROTE_WITHOUT_COMMA = re.compile(
    r'[> ]*On[ ](?=.*\d)(?:.*\n(?![> ]*$)){0,2}?.*\bwrote[ ]*:[ ]*$',
    re.M,
)

# wt., 5 mar 2024 o 10:00 John <john@example.com> napisał(a):
# W dniu 5.03.2024 o 10:00, John pisze:
RE_POLISH_WROTE = re.compile(
    r'[> ]*(?=.*\d{4}[ ]o[ ]\d{1,2}:\d{2})(?:.*\n(?![> ]*$)){0,2}?'
    r'.*\b(?:napisał(?:\(a\)|a)?|pisze)[ ]*:[ ]*$',
    re.M,
)

# John <john@example.com> escreveu (terça, 5/03/2024 à(s) 10:00):
RE_PORTUGUESE_WROTE_DATE = re.compile(
    r'[> ]*.*<[^<>\s]+@[^<>\s]+>[ ]escreveu[ ]\(.*\d{4}.*\):[ ]*$', re.M)

# A date, then an address that ends the header: in angle brackets or before a
# colon. The header is wrapped on three lines at most, without an empty one.
RE_DATE_SMB_EMAIL = re.compile(
    r'(?:\d+/\d+/\d+|\d+\.\d+\.\d+)(?:.*\n(?!\s*$)){0,2}?.*'
    r'(?:<\s?[^\s@]+@\S+>|\s[^\s@]+@\S+(?=.*:[ ]*$)).{0,30}$',
    re.M,
)

SPLITTER_PATTERNS = [
    RE_ORIGINAL_MESSAGE,
    RE_ON_DATE_SMB_WROTE,
    RE_ON_DATE_WROTE_SMB,
    RE_FROM_COLON_OR_DATE_COLON,
    # 02.04.2012 14:20 пользователь "bob@example.com" <
    # bob@xxx.mailgun.org> написал:
    RE_DATE_SMB_EMAIL,
    # 2014-10-17 11:28 GMT+03:00 Bob <
    # bob@example.com>:
    re.compile(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+GMT.*\s\S+@\S+", re.S),
    # Thu, 26 Jun 2014 14:00:51 +0400 Bob <bob@example.com>:
    re.compile(r'\S{3,10}, \d\d? \S{3,10} 20\d\d,? \d\d?:\d\d(:\d\d)?'
               r'( \S+){3,6}@\S+:'),
    # Sent from Samsung MobileName <address@example.com> wrote:
    re.compile(r'Sent from Samsung.* \S+@\S+> wrote'),
    RE_ANDROID_WROTE,
    RE_POLYMAIL,
    RE_UKRAINIAN_WROTE,
    RE_SPANISH_ITALIAN_WROTE,
    RE_NORDIC_WROTE,
    RE_ENGLISH_WROTE_WITHOUT_COMMA,
    RE_POLISH_WROTE,
    RE_PORTUGUESE_WROTE_DATE,
    ]

RE_LINK = re.compile(r'<(http://[^<>]*)>')
RE_NORMALIZED_LINK = re.compile(r'@@(http://[^>@]*)@@')

RE_PARENTHESIS_LINK = re.compile(r"\(https?://")

SPLITTER_MAX_LINES = 6
# Only the start of a longer line is compared with the splitter patterns, whose
# time grows faster than the length of the line.
SPLITTER_MAX_LINE_LENGTH = 2000
# Quotations are looked for in this many lines, unless max_lines says otherwise.
MAX_LINES_COUNT = 1000
MAX_HTML_DEPTH = 500

QUOT_PATTERN = re.compile(r'^>+ ?')
NO_QUOT_LINE = re.compile(r'^[^>].*[\S].*')

# Regular expression to identify if a line is a header.
RE_HEADER = re.compile(r": ")


def extract_from(msg_body: str, content_type: str = 'text/plain') -> str:
    try:
        if content_type == 'text/plain':
            return extract_from_plain(msg_body)
        elif content_type == 'text/html':
            return extract_from_html(msg_body)
    except Exception:
        log.exception('ERROR extracting message')

    return msg_body


def extract_quotation(msg_body: str, content_type: str = 'text/plain') -> str:
    """Return the quoted span removed from a plain-text message.

    The span includes the splitter (``On … wrote:``,
    ``-----Original Message-----``, ``>`` lines). Text after the quote, such
    as a signature, stays in the reply. Returns an empty string when nothing
    was stripped. Only ``text/plain`` messages are split.
    """
    try:
        if content_type == 'text/plain':
            return extract_quotation_plain(msg_body)
    except Exception:
        log.exception('ERROR extracting quotation')

    return ''


def extract_quotation_plain(msg_body: str) -> str:
    """Return the quoted span removed from a plain-text message."""
    _reply, quotation = _split_plain(msg_body)
    return quotation


def extract_quotation_html(msg_body: str) -> str:
    """Return the quoted part of an HTML message as an HTML fragment.

    The fragment is the markup extract_from_html removes, in document order.
    Returns an empty string when the reply is left intact.
    """
    if msg_body.strip() == '':
        return ''
    try:
        html_tree = _html_tree_from_body(msg_body)
        if html_tree is None:
            return ''
        reply, quotation = _split_html_tree(html_tree, collect_quotation=True)
        if not reply:
            return ''
        return quotation
    except Exception:
        log.exception('ERROR extracting quotation')
        return ''


def remove_initial_spaces_and_mark_message_lines(lines: list[str]) -> str:
    """
    Removes the initial spaces in each line before marking message lines.

    This ensures headers can be identified if they are indented with spaces.
    """
    i = 0
    while i < len(lines):
        lines[i] = lines[i].lstrip(' ')
        i += 1
    return mark_message_lines(lines)


def mark_message_lines(lines: list[str]) -> str:
    """Mark message lines with markers to distinguish quotation lines.

    Markers:

    * e - empty line
    * m - line that starts with quotation marker '>'
    * s - splitter line
    * t - presumably lines from the last message in the conversation

    >>> mark_message_lines(['answer', 'From: foo@bar.com', '', '> question'])
    'tsem'
    """
    markers = ['e' for _ in lines]
    i = 0
    while i < len(lines):
        if not lines[i].strip():
            markers[i] = 'e'  # empty line
        elif QUOT_PATTERN.match(lines[i]):
            markers[i] = 'm'  # line with quotation marker
        elif RE_FWD.match(lines[i]):
            markers[i] = 'f'  # ---- Forwarded message ----
        else:
            # in case splitter is spread across several lines
            splitter = is_splitter('\n'.join(
                line[:SPLITTER_MAX_LINE_LENGTH]
                for line in lines[i:i + SPLITTER_MAX_LINES]))

            if splitter:
                # append as many splitter markers as lines in splitter
                splitter_lines = splitter.group().splitlines()
                for j in range(len(splitter_lines)):
                    markers[i + j] = 's'

                # skip splitter lines
                i += len(splitter_lines) - 1
            else:
                # probably the line from the last message in the conversation
                markers[i] = 't'
        i += 1

    return ''.join(markers)


def process_marked_lines(lines: list[str], markers: str,
                         return_flags: list[int] = [False, -1, -1]
                         ) -> list[str]:
    """Run regexes against message's marked lines to strip quotations.

    Return only last message lines.
    >>> mark_message_lines(['Hello', 'From: foo@bar.com', '', '> Hi', 'tsem'])
    ['Hello']

    Also returns return_flags.
    return_flags = [were_lines_deleted, first_deleted_line,
                    last_deleted_line]
    """
    markers = ''.join(markers)
    # if there are no splitter there should be no markers
    if 's' not in markers and not re.search(r'(me*){3}', markers):
        markers = markers.replace('m', 't')

    if re.match(r'[te]*f', markers):
        return_flags[:] = [False, -1, -1]
        return lines

    # inlined reply
    # use lookbehind assertions to find overlapping entries e.g. for 'mtmtm'
    # both 't' entries should be found
    for inline_reply in re.finditer(r'(?<=m)e*(t[te]*)m', markers):
        # long links could break sequence of quotation lines but they shouldn't
        # be considered an inline reply
        links = (
            RE_PARENTHESIS_LINK.search(lines[inline_reply.start() - 1]) or
            RE_PARENTHESIS_LINK.match(lines[inline_reply.start()].strip()))
        if not links:
            # Text between quoted lines answers them: they stay. The rest of
            # the quotation, below the last answer, does not.
            rest = RE_REST_OF_QUOTATION.search(markers)
            if rest:
                return_flags[:] = [True, rest.start(1), len(lines)]
                return lines[:rest.start(1)]
            return_flags[:] = [False, -1, -1]
            return lines

    # cut out text lines coming after splitter if there are no markers there
    quotation = re.search(r'(se*)+((t|f)+e*)+', markers)
    if quotation:
        return_flags[:] = [True, quotation.start(), len(lines)]
        return lines[:quotation.start()]

    # handle the case with markers
    quotation = (RE_QUOTATION.search(markers) or
                 RE_EMPTY_QUOTATION.search(markers))

    if quotation:
        return_flags[:] = True, quotation.start(1), quotation.end(1)
        return lines[:quotation.start(1)] + lines[quotation.end(1):]

    return_flags[:] = [False, -1, -1]
    return lines


def preprocess(msg_body: str, delimiter: str,
               content_type: str = 'text/plain') -> str:
    """Prepares msg_body for being stripped.

    Replaces link brackets so that they couldn't be taken for quotation marker.
    Splits line in two if splitter pattern preceded by some text on the same
    line (done only for 'On <date> <person> wrote:' pattern).

    Converts msg_body into a unicode.
    """
    msg_body = _replace_link_brackets(msg_body)

    msg_body = _wrap_splitter_with_newline(msg_body, delimiter, content_type)

    return msg_body


def _replace_link_brackets(msg_body: str) -> str:
    """
    Normalize links i.e. replace '<', '>' wrapping the link with some symbols
    so that '>' closing the link couldn't be mistakenly taken for quotation
    marker.

    Converts msg_body into a unicode
    """
    def link_wrapper(link: re.Match[str]) -> str:
        newline_index = msg_body[:link.start()].rfind("\n")
        if msg_body[newline_index + 1] == ">":
            return link.group()
        else:
            return "@@%s@@" % link.group(1)

    msg_body = re.sub(RE_LINK, link_wrapper, msg_body)
    return msg_body


def _find_on_date_smb_wrote(msg_body: str) -> Iterator[tuple[int, int]]:
    """Find the spans of RE_ON_DATE_SMB_WROTE, as finditer does.

    finditer tries the pattern at each "On" of the message, which takes minutes
    on a long text. Here only those near the end of a header are tried.
    """
    done = 0
    for wrote in RE_WROTE_END.finditer(msg_body):
        if wrote.start() < done:
            continue
        # A header is wrapped on three lines at most.
        first = wrote.start()
        for _ in range(3):
            first = msg_body.rfind('\n', done, first)
            if first < 0:
                break
        for on in RE_ON.finditer(msg_body, max(first + 1, done, wrote.start() - 4100),
                                 wrote.start()):
            splitter = RE_ON_DATE_SMB_WROTE.match(msg_body, on.start())
            if splitter:
                done = splitter.end()
                yield splitter.span()
                break


def _wrap_splitter_with_newline(msg_body: str, delimiter: str,
                                content_type: str = 'text/plain') -> str:
    """
    Splits line in two if splitter pattern preceded by some text on the same
    line (done only for 'On <date> <person> wrote:' pattern.
    """
    if content_type != 'text/plain':
        return msg_body

    pieces = []
    done = 0
    for start, end in _find_on_date_smb_wrote(msg_body):
        pieces.append(msg_body[done:start])
        if start and msg_body[start - 1] != '\n':
            pieces.append(delimiter)
        pieces.append(msg_body[start:end])
        done = end
    pieces.append(msg_body[done:])
    return ''.join(pieces)


def postprocess(msg_body: str) -> str:
    """Make up for changes done at preprocessing message.

    Replace link brackets back to '<' and '>'.
    """
    return re.sub(RE_NORMALIZED_LINK, r'<\1>', msg_body).strip()


def _split_plain(msg_body: str,
                 max_lines: int | None = None) -> tuple[str, str]:
    """Split a plain-text body into ``(reply, quotation)``.

    Both parts use the same preprocessing as extract_from_plain.
    ``quotation`` is empty when no lines were removed.
    """
    delimiter = get_delimiter(msg_body)
    msg_body = preprocess(msg_body, delimiter)
    # don't process too long messages
    if max_lines is None:
        max_lines = MAX_LINES_COUNT
    lines = msg_body.splitlines()
    lines, not_processed = lines[:max_lines], lines[max_lines:]
    markers = mark_message_lines(lines)
    return_flags: list[int] = [False, -1, -1]
    reply_lines = process_marked_lines(lines, markers, return_flags)
    deleted, first, last = return_flags
    # A quotation that reaches the last processed line goes on below it.
    if not deleted or last < len(lines):
        reply_lines = reply_lines + not_processed

    reply = postprocess(delimiter.join(reply_lines))
    if deleted and first >= 0:
        quotation = postprocess(delimiter.join(lines[first:last]))
    else:
        quotation = ''
    return reply, quotation


def extract_from_plain(msg_body: str, new_text_only: bool = False,
                       max_lines: int | None = None) -> str:
    """Extracts a non quoted message from provided plain text.

    By default the quoted lines that an inline reply answers stay, and so does
    a message forwarded with a comment. With ``new_text_only`` both go: what is
    left is what the sender typed.

    Quotations are looked for in the first ``max_lines`` lines (by default
    ``MAX_LINES_COUNT``). The lines below stay, unless a quotation reaches them.
    """
    reply, _quotation = _split_plain(msg_body, max_lines)
    return _drop_quoted(reply) if new_text_only else reply


def _drop_quoted(reply: str) -> str:
    """Remove the forwarded message and all quotation marker lines."""
    delimiter = get_delimiter(reply)
    kept: list[str] = []
    previous = ''
    for line in reply.splitlines():
        if RE_FWD.match(line) and any(ln.strip() for ln in kept):
            break
        # A '>' that closes a link opened on the line before is no marker.
        in_link = previous.rfind('<') > previous.rfind('>')
        if in_link or not line.lstrip().startswith('>'):
            kept.append(line)
        previous = line
    return delimiter.join(kept).strip()


def extract_from_html(msg_body: str, max_lines: int | None = None) -> str:
    """
    Extract not quoted message from provided html message body
    using tags and plain text algorithm.

    Cut out the 'blockquote', 'gmail_quote', 'yahoo_quoted' tags.
    Cut Microsoft quotations.

    Then use plain text algorithm to cut out splitter or
    leftover quotation.
    This works by adding checkpoint text to all html tags,
    then converting html to text,
    then extracting quotations from text,
    then checking deleted checkpoints,
    then deleting necessary tags.

    A message of more than ``max_lines`` lines of text (by default
    ``MAX_LINES_COUNT``) is left intact.

    Returns a unicode string.
    """
    if msg_body.strip() == "":
        return msg_body

    html_tree = _html_tree_from_body(msg_body)
    if html_tree is None:
        return msg_body

    reply, _quotation = _split_html_tree(html_tree, max_lines=max_lines)
    if not reply:
        return msg_body

    return reply


def _html_tree_from_body(msg_body: str) -> _Element | None:
    """Parse an HTML message body into a document tree.

    Returns None when the tags are nested too deeply: the parser takes
    quadratic time, and the functions that walk the tree are recursive.
    """
    if html_nesting_depth(msg_body) > MAX_HTML_DEPTH:
        return None
    msg_body = msg_body.replace("\r\n", "\n")
    # Cut out xml and doctype tags to avoid conflict with unicode decoding.
    msg_body = re.sub(r"\<\?xml.+\?\>|\<\!DOCTYPE.+]\>", "", msg_body)
    return html_document_fromstring(msg_body)


def extract_from_html_tree(html_tree: _Element) -> str | None:
    """
    Extract not quoted message from provided parsed html tree using tags and
    plain text algorithm.

    Cut out the 'blockquote', 'gmail_quote', 'yahoo_quoted' tags.
    Cut Microsoft quotations.

    Then use plain text algorithm to cut out splitter or
    leftover quotation.
    This works by adding checkpoint text to all html tags,
    then converting html to text,
    then extracting quotations from text,
    then checking deleted checkpoints,
    then deleting necessary tags.
    """
    reply, _quotation = _split_html_tree(html_tree)
    return reply


def _split_html_tree(html_tree: _Element,
                     collect_quotation: bool = False,
                     max_lines: int | None = None) -> tuple[str | None, str]:
    """Return ``(reply_html, quotation_html)`` for a parsed HTML document.

    ``reply_html`` is None when the message is left intact. The quotation
    fragment is built only when ``collect_quotation`` is true.
    """
    removed: list[_Element] | None = [] if collect_quotation else None
    preorder: dict[_Element, int] = (
        {element: index for index, element in enumerate(html_tree.iter())}
        if collect_quotation else {}
    )
    cut_quotations = (html_quotations.cut_gmail_quote(html_tree, removed) or
                      html_quotations.cut_yahoo_quote(html_tree, removed) or
                      html_quotations.cut_zimbra_quote(html_tree, removed) or
                      html_quotations.cut_blockquote(html_tree, removed) or
                      html_quotations.cut_microsoft_quote(html_tree, removed) or
                      html_quotations.cut_by_id(html_tree, removed) or
                      html_quotations.cut_from_block(html_tree, removed)
                      )
    pieces: list[tuple[float, _Element | str]] = []
    if removed is not None:
        pieces = [(float(preorder[element]), element) for element in removed]
    html_tree_copy = deepcopy(html_tree)
    copy_positions: dict[_Element, int] = {}
    if collect_quotation:
        copy_positions = {
            copy: preorder[source]
            for source, copy in zip(html_tree.iter(), html_tree_copy.iter())
        }

    number_of_checkpoints = html_quotations.add_checkpoint(html_tree, 0)
    quotation_checkpoints = [False] * number_of_checkpoints
    plain_text = html_tree_to_text(html_tree)
    plain_text = preprocess(plain_text, '\n', content_type='text/html')
    lines = plain_text.splitlines()

    # Don't process too long messages
    if len(lines) > (MAX_LINES_COUNT if max_lines is None else max_lines):
        return None, ''

    # Collect checkpoints on each line
    line_checkpoints = [
        [int(i[4:-4])  # Only checkpoint number
         for i in re.findall(html_quotations.CHECKPOINT_PATTERN, line)]
        for line in lines]

    # Remove checkpoints
    lines = [re.sub(html_quotations.CHECKPOINT_PATTERN, '', line)
             for line in lines]

    # Use plain text quotation extracting algorithm
    markers = mark_message_lines(lines)
    return_flags: list[int] = []
    process_marked_lines(lines, markers, return_flags)
    lines_were_deleted, first_deleted, last_deleted = return_flags

    if not lines_were_deleted and not cut_quotations:
        return None, ''

    if lines_were_deleted:
        #collect checkpoints from deleted lines
        for i in range(first_deleted, last_deleted):
            for checkpoint in line_checkpoints[i]:
                quotation_checkpoints[checkpoint] = True

        if collect_quotation:
            html_quotations.collect_quotation_fragments(
                html_tree_copy, 0, quotation_checkpoints, copy_positions, pieces
            )
        # Remove tags with quotation checkpoints
        html_quotations.delete_quotation_tags(
            html_tree_copy, 0, quotation_checkpoints
        )

    if _readable_text_empty(html_tree_copy):
        return None, ''

    # NOTE: We remove_namespaces() because we are using an HTML5 Parser, HTML
    # parsers do not recognize namespaces in HTML tags. As such the rendered
    # HTML tags are no longer recognizable HTML tags. Example: <o:p> becomes
    # <oU0003Ap>. When we port this to golang we should look into using an
    # XML Parser NOT and HTML5 Parser since we do not know what input a
    # customer will send us. Switching to a common XML parser in python
    # opens us up to a host of vulnerabilities.
    # See https://docs.python.org/3/library/xml.html#xml-vulnerabilities
    #
    # The down sides to removing the namespaces is that customers might
    # judge the XML namespaces important. If that is the case then support
    # should encourage customers to preform XML parsing of the un-stripped
    # body to get the full unmodified XML payload.
    #
    # Alternatives to this approach are
    # 1. Ignore the U0003A in tag names and let the customer deal with it.
    #    This is not ideal, as most customers use stripped-html for viewing
    #    emails sent from a recipient, as such they cannot control the HTML
    #    provided by a recipient.
    # 2. Preform a string replace of 'U0003A' to ':' on the rendered HTML
    #    string. While this would solve the issue simply, it runs the risk
    #    of replacing data outside the <tag> which might be essential to
    #    the customer.
    remove_namespaces(html_tree_copy)
    # html.tostring accepts any element, not only html.HtmlElement
    s = html.tostring(cast(html.HtmlElement, html_tree_copy), encoding="ascii")
    if not s:
        return None, ''

    quotation = _render_quotation_pieces(pieces) if collect_quotation else ''
    return s.decode("ascii"), quotation


def _render_quotation_pieces(pieces: list[tuple[float, _Element | str]]) -> str:
    """Serialize quotation elements and text in document order."""
    parts: list[str] = []
    for _position, piece in sorted(pieces, key=lambda item: item[0]):
        if isinstance(piece, str):
            rendered = _render_html_text(piece)
        else:
            remove_namespaces(piece)
            raw = html.tostring(cast(html.HtmlElement, piece), encoding="ascii")
            rendered = raw.decode("ascii") if raw else ''
        if rendered:
            parts.append(rendered)
    return ''.join(parts).strip()


def _render_html_text(text: str) -> str:
    """Escape text the same way element serialization does."""
    holder = html.Element('span')
    holder.text = text
    raw = html.tostring(holder, encoding='ascii', with_tail=False)
    if not raw:
        return ''
    outer = raw.decode('ascii')
    prefix = '<span>'
    suffix = '</span>'
    if outer.startswith(prefix) and outer.endswith(suffix):
        return outer[len(prefix):-len(suffix)]
    return text


def remove_namespaces(root: _Element) -> _Element:
    """
    Given the root of an HTML document iterate through all the elements
    and remove any namespaces that might have been provided and remove
    any attributes that contain a namespace

    <html xmlns:o="urn:schemas-microsoft-com:office:office">
    becomes
    <html>

    <o:p>Hi</o:p>
    becomes
    <p>Hi</p>

    Start tags do NOT have a namespace; COLON characters have no special meaning.
    if we don't remove the namespace the parser translates the tag name into a
    unicode representation. For example <o:p> becomes <oU0003Ap>

    See https://www.w3.org/TR/2011/WD-html5-20110525/syntax.html#start-tags


    """
    for child in root.iter():
        for key, value in child.attrib.items():
            # If the attribute includes a colon
            if key.rfind("U0003A") != -1:
                child.attrib.pop(key)

        # Comments and processing instructions have non-string tags
        if not isinstance(child.tag, str):
            continue

        # If the tag includes a colon
        idx = child.tag.rfind("U0003A")
        if idx != -1:
            try:
                child.tag = child.tag[idx+6:]
            except ValueError:
                # What follows the colon is no tag name, as in <http://x.y>.
                pass

    return root


def split_emails(msg: str) -> str:
    """
    Given a message (which may consist of an email conversation thread with
    multiple emails), mark the lines to identify split lines, content lines and
    empty lines.

    Correct the split line markers inside header blocks. Header blocks are
    identified by the regular expression RE_HEADER.

    Return the corrected markers
    """
    msg_body = _replace_link_brackets(msg)

    # don't process too long messages
    lines = msg_body.splitlines()[:MAX_LINES_COUNT]
    markers = remove_initial_spaces_and_mark_message_lines(lines)

    markers = _mark_quoted_email_splitlines(markers, lines)

    # we don't want splitlines in header blocks
    markers = _correct_splitlines_in_headers(markers, lines)

    return markers


def _mark_quoted_email_splitlines(markers: str, lines: list[str]) -> str:
    """
    When there are headers indented with '>' characters, this method will
    attempt to identify if the header is a splitline header. If it is, then we
    mark it with 's' instead of leaving it as 'm' and return the new markers.
    """
    # Create a list of markers to easily alter specific characters
    markerlist = list(markers)
    for i, line in enumerate(lines):
        if markerlist[i] != 'm':
            continue
        for pattern in SPLITTER_PATTERNS:
            matcher = re.search(pattern, line)
            if matcher:
                markerlist[i] = 's'
                break

    return "".join(markerlist)


def _correct_splitlines_in_headers(markers: str, lines: list[str]) -> str:
    """
    Corrects markers by removing splitlines deemed to be inside header blocks.
    """
    updated_markers = ""
    i = 0
    in_header_block = False
    for m in markers:
        # Only set in_header_block flag when we hit an 's' and line is a header
        if m == 's':
            if not in_header_block:
                if bool(re.search(RE_HEADER, lines[i])):
                    in_header_block = True
            else:
                if QUOT_PATTERN.match(lines[i]):
                    m = 'm'
                else:
                    m = 't'

        # If the line is not a header line, set in_header_block false.
        if not bool(re.search(RE_HEADER, lines[i])):
            in_header_block = False

        # Add the marker to the new updated markers string.
        updated_markers += m
        i += 1

    return updated_markers


def _readable_text_empty(html_tree: _Element) -> bool:
    return not bool(html_tree_to_text(html_tree).strip())


def is_splitter(line: str) -> re.Match[str] | None:
    """
    Returns Matcher object if provided string is a splitter and
    None otherwise.
    """
    for pattern in SPLITTER_PATTERNS:
        matcher = re.match(pattern, line)
        if matcher:
            return matcher
    return None


def text_content(context: _XPathContext) -> str:
    """XPath Extension function to return a node text content."""
    text: str = context.context_node.xpath("string()")
    return text.strip()


def tail(context: _XPathContext) -> str:
    """XPath Extension function to return a node tail text."""
    return context.context_node.tail or ''


def register_xpath_extensions() -> None:
    ns = etree.FunctionNamespace("http://mailgun.net")
    ns.prefix = 'mg'
    ns['text_content'] = text_content
    ns['tail'] = tail
