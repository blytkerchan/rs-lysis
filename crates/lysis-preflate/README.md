# lysis-preflate

The preflate prep step for Lysis, as a plugin. It finds the deflate streams
in gzip, ZIP and PNG files and replaces each one with its inflated text and
the corrections that rebuild it exactly, so Lysis's codecs compress the text
itself. Undoing it gives back the original file, byte for byte.

It is a separate program that Lysis runs in its plugin sandbox, and it is
released on its own, signed. Install it in Lysis's plugin folder
(`~/.lysis/plugins/lysis-preflate/` by default) with its signed manifest.

## Licence

The plugin's own code is under the Apache License, Version 2.0, like the
rest of Lysis. It is built with [preflate-rs](https://github.com/microsoft/preflate-rs)
(Apache-2.0), which depends on the `cabac` crate, licensed under the GNU
Lesser General Public License, version 3 or later. The plugin program
therefore contains LGPL code; Lysis itself does not.

Its releases don't yet carry what those licences ask of a binary: the
licence texts and notices of the code it is built from, and its
corresponding source. They will before the first release. A plugin you
rebuild yourself, with a changed `cabac` or otherwise, runs only in a
development build of Lysis that trusts your own signing roots, since a
release build runs only plugins signed under Vlinder's roots.
