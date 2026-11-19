# PACKeM Specification

## Introduction

This directory contains the files used to generate the specification documents.

The content of the specification is captured in file "packem-spec.md" in kramdown-rfc format.

## Tools

The tools needed to create specification derivatives from the original content:

```shell
$ sudo apt install ruby-full
$ sudo gem install kramdown-rfc
$ sudo apt install xml2rfc weasyprint fonts-noto aasvg
```

## Generate

The content of the specification can be converted to formats other than the original one:
* HTML
* Text
* XML
* PDF

The following commands are used to generate other formats from the original content:

```shell
$ cd .../packem/docs/packem
$ kdrfc -h -t packem-spec.md
$ xml2rfc --pdf packem-spec.xml
```