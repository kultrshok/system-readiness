#!/usr/bin/env python3
# common: the few words and helpers that every kind of gate shares.
RED, WARNING, NOTE, PASS, NA = "red", "warning", "note", "pass", "na"


class CantTell(Exception):
	"""A question the system could not answer, worded for the person. The gate that asked counts as failed."""


def option(key, label, kind, default, **more):
	return dict(key=key, label=label, kind=kind, default=default, **more)


def some(names, limit=5):
	names = list(names)
	return ", ".join(names[:limit]) + (" and %d more" % (len(names) - limit) if len(names) > limit else "")


def plural(count, word):
	return "%d %s%s" % (count, word, "" if count == 1 else "s")
