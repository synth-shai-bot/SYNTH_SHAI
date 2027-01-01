"""Pin the trusted JNI export check and the baseline dirty-tree refusal.

Existing tests only build ELF magic bytes, so these tests embed tiny shared libraries
compiled with Android NDK 27.2.12479018 clang (--target=<triple> -shared -fPIC -nostdlib
-s -Wl,--build-id=none): AArch64 (aarch64-linux-android24), x86_64 (x86_64-linux-android24)
and 32-bit ARM (armv7a-linux-androideabi24). They are read as data, never loaded.
Embedding them means the tests run without a compiler or the NDK.
Standard library only; no Gradle and no network.
"""
import base64
import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent
VOICE_FILE = "android-voice-research/app/src/main/cpp/chat.cpp"
NATIVE_ENTRY = "lib/arm64-v8a/libshai_local.so"
EXPECTED = "Java_org_tuuwanasavi_synthshai_LocalEngine_generate"
EXTRA = "Java_org_tuuwanasavi_synthshai_LocalEngine_extra"
DIRTY = "PR working tree has uncommitted changes; baseline reads HEAD only"
NO_STATUS = "cannot read the PR working tree status"
X86_64_ENTRY = "lib/x86_64/libshai_local.so"
ARM32_ENTRY = "lib/armeabi-v7a/libshai_local.so"
OVERLOAD = EXPECTED + "__Ljava_lang_String_2"
EVIL_PKG = "Java_evil_pkg_LocalEngine_generate"
WEAK_EXTRA = "Java_com_evil_Hook_run"
GENX = EXPECTED + "X"
NO_DYNSYM = "has no dynamic symbol table"


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


calls = load("calls_mutation_pins", "tools/gradle/verify_guard_calls.py")
baseline = load("baseline_mutation_pins", "tools/gradle/verify_guard_baseline.py")

# zlib-compressed libshai_local.so fixtures (see the module docstring for how they were built).
# honest: the expected Java_ export plus ordinary_function (its only Java_ export).
# extra: the expected Java_ export plus LocalEngine_extra.
# zero: ordinary_function only, no Java_ export.
# overload: only the JNI overload LocalEngine_generate__Ljava_lang_String_2 as a Java_ export.
# evilpkg: only Java_evil_pkg_LocalEngine_generate as a Java_ export.
# weak: the expected Java_ export plus a WEAK Java_com_evil_Hook_run.
# x64extra: x86_64 build with the expected export plus LocalEngine_extra.
# arm32extra: 32-bit armeabi-v7a build with the expected export plus LocalEngine_extra.
# undef: the expected Java_ export plus an undefined (imported) Java_com_evil_Imported_call.
# genx: only LocalEngine_generateX as a Java_ export (the expected name plus a trailing X).
# infix: the expected Java_ export plus hook_Java_x, where Java_ is not at the start.
# nodynsym: the honest library with its .dynsym section renamed .xynsym.
# trunc: the honest library cut to 1280 bytes, inside its section headers.
# The following malformed fixtures are copies of the NDK-built libraries, patched by hand.
# In both honest and extra, .dynsym starts at file offset 512 (24-byte entries 0, 1 and 2
# at offsets 512, 536 and 560) and .dynstr starts at file offset 620.
# index0: honest, with the 17-byte name ordinary_function (.dynstr offset 53) overwritten by
# Java_evil_hook and zero padding. Entry 2 was copied into entry 0 (normally the null symbol)
# as a defined GLOBAL FUNC (st_info 0x12) with st_shndx 6, and entry 2's st_name was set to 0,
# the empty name. Entry 0 is therefore a defined Java_ export seen only by a scan from index 0.
# index0_expected: honest, with entry 1 (the expected Java_ export) copied into entry 0, and
# entry 1 zeroed. The expected export is only at index 0.
# hidden: extra, with entry 2's st_other byte (file offset 565) set from 0 to 2 (STV_HIDDEN).
# duplicate: honest, with entry 2's st_name (file offset 560) set from 53 to 1, so entries 1
# and 2 both name the expected Java_ export.
# capital: honest, with the g of LocalEngine_generate (.dynstr, file offset 664) changed to G.
# Its only Java_ export is therefore LocalEngine_Generate, which differs only in case.
# object: extra, with entry 2's st_info byte (file offset 564) set from 0x12 (GLOBAL FUNC)
# to 0x11 (GLOBAL OBJECT). The extra Java_ export is therefore an STT_OBJECT symbol.
# local: extra, with entry 2's st_info byte (file offset 564) set from 0x12 to 0x02 (LOCAL FUNC).
# notype: extra, with entry 2's st_info byte (file offset 564) set from 0x12 to 0x10 (GLOBAL NOTYPE).
# protected: extra, with entry 2's st_other byte (file offset 565) set from 0 to 3 (STV_PROTECTED).
# internal: extra, with entry 2's st_other byte (file offset 565) set from 0 to 1 (STV_INTERNAL).
ELF_FIXTURES = {
    "honest": (
        "eNqtVM1u00AQ3sQtCm0PEemholVrCQ4pFMdxkiYpF0AtrVAOtCfExWy8G9tg70brTSAIiT4Cj9EHQOLa"
        "B+DACXHkgngABBckyrrZbWxD+JE6kv1lPs+3OzuzmZc7nbv5XA4o08AbMPEAuCXxw0ySa4GCeM+DOXBB"
        "+DOJuCwe59JYkHxO6qbZopZGUJzoZpPfS2kspsNTujjXstSVr6TxUJ1zIa3L/6NOoTrfwSeOZv5jP1Xz"
        "+1L3Oj/2s7gC0qhquC90F8D5WZzPJXFyVVd1robkV0q/9lM9l2Ni7jSzYuwXPje/lJxXBrgHh9CmzLX5"
        "YPAUEhjBoW9HI8K9yIO+3aEODHaI6xNsu5hgBjkGlCGfQDayewPicJ8SsceydnNJ9uaR6JMp0BO4neh7"
        "7vkByL1YzS0vrJ1ycXy5OMl3UTwbcR0TnLKP2tq1Y81+r4PDgxhjbjXT3+8nJzTZt7Payz7NS3dJ4qzE"
        "QH6fk/6uxK8/xuvt5ac0pOOTJ5ht6Z3Otl5tGaZRA7cJYtRHerlq1Ztmu9ne0K/3XSreXRpwAQGPnTCI"
        "uS6MMNIp0VnDslrVprOuOwEkrj7ELBJllYvqZY/zfrRVqcDx6oZLqRvgiA6Ygw2HhhVOaeCIfpFKEAzD"
        "G31GH2OH66hlmjVYb2yiah3WEO62zEbdQRA2rHav1+2ZFmp3rU1rHQADjUg0CoHhkoHhwcgbM5wBA3t2"
        "j8EQ2x5KeMDg+Bk/jYKh7wCD4YBRuw+RuBwuiNMKMREBkSdW4bB7Lvd/ftLOyQ+Je2fzchxbyPT7oni+"
        "iTuiZKqvCq+C9P8+ewdLcu185t4o3P1NvklblpzST5sjIDNHlK1n9O/yadzOxGfzryVmbmpOa5n5PGX/"
        "ttSq8X82P7X0/NQy+6t170hOfT+S+iNJPFj4c/32JWdmeKV/O6X+Ch8m9k4alwdFf+nfT0dZuyw="
    ),
    "extra": (
        "eNqtVUFv0zAUdpoNlW2Hie0wMbRFgsMGI03Tdm0HB0AbqlAPbEcuwY3dJJDYVeIWhpDYj4DfAsdJXHbg"
        "hBBnLogrEgIhITGc1V4TQ4FJe1L69b28z35+n/v6bKt9u6BpQJoOXoKRB8ANgd8nsrEGKPLPaTAFznB/"
        "IpOn4r6Wx6KIa4I3zqp6HsHsiDeZfT+Xx9l8eo6X1toSvNbFPO6J9FczeV7hP3kS5fl2PjI0cYL9ZM/v"
        "Ct67wtBX8QLIo+zhNuedAadnaT3n+MllX+W5aiJ+fe53PeVzPq2L12vwLqZ+8VP9y+u38y/AHTiADo09"
        "h/X7jyCBCRwETrJLmJ/4MHDa1IXhFvECgh0PExxDhk/CwY9ZDNMaFvVrC0K7+1xHi6PPcTNzL7QnO0B7"
        "uqQtziwfxdL8ldnReeb5s5b2OROT9kFfvryvO+8NsLeTYhpbUvT/cXhIs7oeayN0nBbugsBJgaF4PyX8"
        "rsCvP4frtQpjBGsH5CGON4x2e9MoN0zLrICbBMU0QMZK2a7WrWa9uWZc6XmUf3ZoyDiELHWiMI11YIKR"
        "QYkR12y7Ua67q4YbQuIZAxwnAY8PFzVWfMZ6yUapBIermx6lXogT2o9dbLo0KjFKQ5drQ0phOIiu9mL6"
        "ALvMQA3LqsBqbR2Vq7CCcKdh1aougrBmN7vdTteyUbNjr9urAJholyS7ETA90jd9mPjDCIuBiX2nG8MI"
        "Oz7KeMBkXPyjLBgFLjBjHMbU6UGEAuKBtKwIE56Q+HwVBjun8vuYHsk5+iKwdTxPh7lFRe+z/PnG74ik"
        "SV0lXgL5uaDewTmxdkG5NxK7f6g3a4siJvnj5gxQ5oy0VYX/uZDHTSVfrb+Smcm5Oa4r83vM/k3BlX8P"
        "x/NVz89XXdlfrntLxOT7A8E/EIHGzN/7ty1ilhKX/Ddj+i/xXmbvrD0XB0X/0O8XwybMnA=="
    ),
    "zero": (
        "eNqtVM1u00AQHttpFZoiVQ2HikitBZcEiuM4SZOUS0HAKYe2Ry5h7XVsg+2NbKdqEBJ9BB6CB+iNax+A"
        "AyfOXHgEuIAo62Q3sVcNP1JHsj/P7Hw762929+3T/jNZkoCbAh9g4QEcMHxRyMa6UKTvEqzBKvULmTwR"
        "L6Q8FllcYrxl9l7OI2wseCvZ8c088vk5ZnnpWs8Z7/xOHs9Y+uHNPE/+R96ZUPf4a4IL/1GPa37IeJjx"
        "RLwFeeQaHlHeKlyfpevZpH8u6iplntvTgcI8XrbeaUAi7IUomgyG49BKPBLSsYrycIPlHNCP6kJekF4f"
        "g/RmW6qs70xjW+nYRqZ/1L4oO/culMHn9Htb0PnH5SXJ6jfXgOlVYu4WwxWuMxtfY36Z4bdfs/l0eYkw"
        "fS98ZUf7ar//RG10NV1rwqMQR8TDarVhtDp6r9PbVe+PHELfJvETCn6SOoGfxkwU21gloRq1DaPb6Fg1"
        "1fJR6KgndhRTudikatVNklG8X6+j2eyaQ4jj2zEZR5atWSSoJ4T4lou8sO77J8GDUURe2lai4q6uN1Gr"
        "vYcbLdTEttnV2y0LI9Q2esOhOdQN3DONPaMGoOFJGE8C0JxwrLkodmeRJALNdgfDCAX2wMUZD7TEPk2m"
        "WSjwLNAi24/IYIQwbboD6bICO6QJsUtnSZB5LfuwtGjn4oOhPr+3ZrlFod836POd7hFO433lqEL+/BWF"
        "+mU2tyzsG47lK9abtQqLcf6y8wzCeeZWE/inch53hXxx/c3M3Ze7L+Wr88X6PcZVQLjH5Pw9pgj1+fl+"
        "zGJ8XL/LkAU+rf9ZvyMW04U4539coj/H55naWfvJgvgv/fsNcZ6kBA=="
    ),
    "overload": (
        "eNqtVc9v0zAUdpptGlsPE+UwsWlEYodNjDRN260dl4I2NE09sHFDkyI3dpOMxK4ct1A0if0BHPhvuP"
        "bIgTP/ARJHLnBBYjirvSaB8kPak5Kv79mf/fw+5/X1fvtxQdOAMh28AxMPgJbELzPpWAPMi/ciWABz"
        "wp9JzcvjSMvivIxrkjfNtvQsgqUJbzY9XsriUnZ6hpfk2pK81t0snqt8i1le4R95CtX5jj9xNPMf+6"
        "maP5G894Wxn8dVkEVVwyPBmwPXZ0k+N8XJVV3VuQ5lvFb6VU/13E4CC5eZGYl/dmGtl9y3JjiEA+hQ"
        "5jm8338BCYzhIHDiIeF+7MPAaVMXhvvECwh2PEwwgxw7Tvs0YYWQeM5TzgIBNqAMBQSyodPtE5cHlA"
        "BtRX+wKvVCQruawFDgQe4+aK+OgXa2pq0U71zGlsWzsTQ5x63kLiX1TcWUGeD8eKQ7H1sSk9haTvfv"
        "Fxc0reeVJlK/RekuS5yVGMrxBemfSPz6Y7zeQWGKUO2APMds12i394xKw7TMKnhIEKMBMjYqdm3Hau"
        "40t4x7PY+Kd4eGXEDIEycKk1gHxhgZlBisbtuNyo67abhJsY0BZrGorFzU2PA578W75TIcr256lHoh"
        "jmmfudh0aVTmlIau0JGUw3AQ3e8xeopdbqCGZVVhrb6NKjVYRbjTsOo1F0FYt5vdbqdr2ajZsbftTQ"
        "BMNCTxMAKmR/qmD2N/HOEMmNh3ugxG2PFRygMmxy/55SwYBS4wGQ4ZdXoQifvhgSStCBMxIfbFKhx2"
        "ruW7WJzIOfkh8eCqj47nzuf0viGeb+KOKJrSVeE6yPaD/B0sybULuXuj8OQ3+aZtRcYUf1p/Abn+om"
        "wzx/9cyOJebn4+/2qqF2f6t57r21P2b0qu+lu46qt6tq/quf3Vuo9kTI2PJH+k+nTxz/U7kjErF1f8"
        "D1Pqr/BZau+0vZEHRX/R7yfUCsXj"
    ),
    "evilpkg": (
        "eNqtVM1u00AQXsdpFdocKtJDRFGxRA+tKI7j/DQpl4JaVKEcaA8cuJiNd2Ob2ruRvY0oQqKPwLEPwD"
        "tw7ZEDZ+4ckHgBuCBR1s1uYi+EH6kj2V/m83yzuzObeb3Xe1jQNCBNB+/A1ANgR+D7YpbrgBJ/L4IF"
        "MM/9YiZOxXMtjyXBa0I3y4p6HsHSVDeX/V7J41I+PKdL91oVuurtPJ6K8C/lvK7wjzqJ8nyHnxkq/s"
        "d6suaPhe5tYeyreBPkUdbwgOvmwdVZup/r/OSyrvJca4IvV37tp3xupPeoVJzwO08+gYr7xgSP4Ag6"
        "eBSEzvDIc3rUheEe8QKCHQ8THEOGAY1RQGB84gyOicsCStIcK/q9qujFM94Xi6PPcTfTZ+3lIdBerW"
        "or5VuXXBq/vjTd3zJ/NtO6ZThpBjg9PNedjzsCU25V6ef3iwua7dOk1qIvi8KtCpwTGIrvC8JvC/z6"
        "Y5xvvzCjAb2AHOF42+j1do16x7TMBrhPUEwDZKzX7eaW1d3qbhp3hh7l7z4NGYeQpU4UplwfJhgZlB"
        "hxy7Y79S13w3BDSDxjhOOE11UkNdZ9xobJdq0Gx9lNj1IvxAk9jl1sujSqMUpD14cBqYXhKLo7jOlz"
        "7DIDdSyrAZutNqo3YQPhfsdqNV0EYcvuDgb9gWWjbt9u2xsAmOiEJCcRMD1ybPow8ccMi4GJfWcQww"
        "g7Psp4wGT4BbuMglHgAjPGYUydIUT8dngg3VaECQ9IfJ6Fwf6V3PfFaTunPwTuT+bjOLak9Psaf77x"
        "OyJlsq8S10D+f67ewYrIXVDujcT2b/abtRXBSf2suQGUuSFtQ9GfF/K4q8Sr+29kZmxuLuvKPJ6xfl"
        "do5bifzEs9Py91ZX2Z94Hg5PczoT8ThF/+c/0OBGcpvNR/mFF/iU8za2cNiYOiv/TvJ6mIsRY="
    ),
    "weak": (
        "eNqtVc9v0zAUdpoNlW2Hil4Qk0YEO2xipOmvtR0cBmIIoR62iQPisMyN3SRbaleJWyiaRA8cOHCAI3"
        "8J1/0BO/MfILgjuCAxnNVeE2/lh7QnOV/f5/fZjt/L66uN5sOMpgFpOvgIxh4A6wKt6SRXB1n+nAUz"
        "4BL3pxJxKh5qacwKXhO6SYb0NILcWDednM+n8SpIY1IXn3UodMObCorw4Vxal/lXHUi/3/Znhqb+Yz"
        "9555tC9zUz8lVcBGmUd7jFdZfAxVl8niv8zeW9yveq8nGD84HCN0U8y5/NsxzXYmJmSuO1kYv97Jfa"
        "t6fv9z7knXcmeAz70Kaha7Ne7zkkMIJ9344GhHmRB327SR0YbBDXJ9h2McEhZHikcWjHxn0/sB9Rum"
        "+HPQJoiHwCw4Hd7hGH+ZTE+8/rdxZP6huAA57buxxfc9zk+JYjSqcdaC+3gXawoM3PXT/h4nqq58bv"
        "FXMr8VC4uO6NBBebAYbbh7r9aVfgusB4bkGpm5/HxzRZD6c5FfmfVepbfpZvxPyM8HcEfv81Wm83My"
        "HRTZ/s43DNaDYfGMW6aZllcI+gkPrIWCqWKjWrUWusGLe6LuXPFg0Yh4DFTieIuRaMMDIoMcJqqVQv"
        "1pxlwwkgcY0+DiN+92JRY8ljrButFQpwtLrpUuoGOKK90MEmT2KBURo4PNekEAT9zu1uSPewwwxUt6"
        "wyrFRXUbECywi36la14iAIq6VGu91qWyXUaJVWS8sAmGhAokEHmC7pmR6MvBHDQmBiz26HsINtDyU8"
        "YDL8gp1EwY7vADPEQUjtLkS8glwQH6uDCQ+IPL4Kg60L+a5mx+kc/xC4e9qHR7FZJd+X+fjBa0TKZF"
        "4lLoF0P8kq++fF2hmlbiTunHPepM0LTuon9Seg9Cdpy4o+p6fxiRKvnr+c6OWp/q8rfX/C/g2hlX8r"
        "p/1YT/dlXdlf9oX7gpPzZxrx3J/vb0twFjj/oEcT7l/is+TeCTsSevSX/P0GGATQOA=="
    ),
    "x64extra": (
        "eNqtVUFv0zAUdpIxyjagYjtMFEEkOGwC0jRt13YgtME2TaiHbYILAgU3cZNAEleJWzaEBCckJA678F"
        "84cEDalRPiL0xcKyG4IDGcxW6TiAKT9iTn63t+n/38nv36crW5JgoC4CKBW2CoAbDEUD6RtNVBjn4n"
        "wQQYp/pYwi+LH4U05phdYLxR0pTSCPJDXhTKBrNvTKexANKY5EWxdhivczmNr5j77lSaJ/4njyM/39"
        "Y+MceOsB/P+QbjfRFjPYsXQBp5Djcpbxwcn0TxnKMn53mdZPYqsz/O2IXEOB/FReOVaRYjPfe19m3v"
        "88w7cBf2oI4DSyfd7jPowxD2HD3c8Ykd2tDRm9iA7qpvOT7SLeSjABJ0FA7aJgGMYihIN2ZZ7V7QOl"
        "YovqV4j+IMj/f5FhC280Jh6mRuV4jzGY2lPDvT8pn8a/HO6fE16sDmbtKhjpjncn/9zf776NCP9s5e"
        "WmG6dKgfzl/M3JOfBwc4Wf9BDcV0fmcZ8mfosvkJprcZfv8Vr7cujnpYjv8UBYtys7kil+qKqpTBsm"
        "8G2DHluZJWqamNWuOafLVjYfptYZdQcEmkeG5ka8EQmTL25aCqafVSzZiXDRf6ltxDQehQe7yoPGcT"
        "0gkXi0UYr65YGFsuCnE3MJBiYK9IMHYNWkO/6Lo973onwE+QQWSzrqplWKkumKUKLJuoVVerFcOEsK"
        "o12u1WW9XMRktb0OYBUMwdP9zxgGL5XcWGoR1bSAAUZOvtAHpIt82EBhRCL8mhF/QcAygBcgOsd6Bp"
        "Or4ForA85FOH0KarENg6lnc0OSzn8AfD9UHfjX1zmXqfouMHvSOcxuvK8QpI949cZv9ptraYuTcc23"
        "+INykFZuP8Uf0IZPoRl/kMvy+m8WHGPxt/OdG7U/1eyvT5dNseSINx+d/IoA9L6T4sZfbn69xmNj7f"
        "Z/w+M+Sn/p6/TWZTM3bO/zQi/xwfJPZOygeWaPMf9fsNFdfU/g=="
    ),
    "arm32extra": (
        "eNqVVM1u00AQHjttSNMWQgmiFKmyKlS1ojiOmzRJ4UAE5YDSA1WPoGhtbxyD443sTWhPSIhX4C14Cz"
        "hy4g0QQlx6Q3BBIszaa9WEHGCkz7Pzuzs7O3550HmoKAqklIMtSKUa4n0OPyrM10CDAtoWoQh5aUsR"
        "ByDmIMF5toTmVAkhlBJ7LK8kKCVqmM/Yy2gvbyS4h/LZMsT7Crs6wy6Ql/sffeHOrPj0bI/RDjMoLz"
        "n6DM/wk2IVEqT1TVNcD9ZRQL6CVdSRL2Vk5fyKYA1xU4WSWBe+Nr69+1h+A4/ImHRZ6Hb5aPSCBCQi"
        "Y68bnQa8H/WJ1+0wm/gHgesFtOvSgIaE0/+JoSc8JKIGebfTHPF5fVL5lJN8HZKz/5xMmCLvpYaLxU"
        "yfXqNcRN5DfP81YU626R0veE7Dfa3TeaBVm7qh70I7cELmOdpW1aw1jFajtaPdGroMvxbzOTKfC2Hg"
        "C51FIupoLNDCumk2qw17W7N9ErjamIaRh/okqbbV53wY7VcqJMmuu4y5Po3YKLSpbrNBhTPm23gfQc"
        "X3x4Pbw5A9ozbXnKZh7JJafc+p1siuQ62mUa/ZDiF1s9XrWT3DdFqWuWduQ/sO1kMosTxQqri8b+pG"
        "C/LFC+2CsqAWc0vKRbiklJTL6spcWbkK13KrynVlTd1QNhXQndMgOh2A7gYjvU+ifqLhIejto0Odnn"
        "jOCegc+xMbyMCzQQ+pH7LukDiOF7ggqhjQgCcRhPPQs0acRqBHfUzEiQX/TKJFi5DMj+ingBHPvHzD"
        "sr8LiB/Ye+En+iqgZeY6nYErMlaV70GgN7WfoBtypl7BnzM1P5VvU8bk5TyJf0Qp+x+RfEf6iL3jGV"
        "eTGc9l/MT7rUsu9Mfod4x+b5f/Pt8DuTakLPw+TNUhcJjkGqZ6DYW7M+p9mjmLoCcouDP8fgNMs8U7"
    ),
    "undef": (
        "eNqtVUFvFDcUfjOzkDQJ0ZJUKmooGalBAhEmm80u2VAhtelSKFohiDhxmXhnvLPTzo5XHu+2gUjk0B"
        "8QJA5cqDi2t9567Pbea7mBeqnaY6UKJIRC8GTt7NhKAggseT752d/ze+PPz3cu1r4yDQNks+BXGIwA"
        "Phf476GsrQLD/DsOR+AwH+cy63TsGSoOC7shePs1ZqkI+QHvUHZ+UsUaqJjlpbH2BK/3qYp/ybjHVJ"
        "75Gl4PVJT5rfzN/Nxb7Cf/+TXBA2v3QBQ8DirKf3id8w7D+2uXBr9AaWmcEzC0+79lvmVhXxf2DzPr"
        "TYEfp4aRnYjzqW34n8X/J71NB66gLnIJDVzW6XyHYpSgbugmazFrJk0UujXioehiHIQxdgMcY4oYBk"
        "L9MEZ0zW10Yo+FJO578UjLxd0wcr9utQll2Hc5NwK4PyPOMweKvo0p67PjIkbGEy5xXOd4WZUBGLdW"
        "wFg/YUyNTe/YjvFeyQ/yT93Ppj0vcq+O56tjn+R/NB/kqmPT+eo4PHks1tqwsdKz3Edbt3/7ecuCu6"
        "MA97Zu//5TavuP27iLX45eWX6eX564a5vTj6Zt60/Zd+au8rl6f+6EprsX29skq6eP5P01B3oGEX9W"
        "Xhsz6rkNCdzVlCCOanxZFn4Q8yNi7Al8+rIfz6r5dvrbnJQXOYy/xfS8XatV7fmKU3AW4IvYpyT07V"
        "PzxdJiYWlxadY+0w4I/9ZJxDhELB20otRWRwn2bRLbtFwsVuYXvdO2F6E4sLuYJlw2wql9qslYOzk/"
        "N4f63p2AkCDCCelQDztcVnOMkMjjeoznoqjbOtum5BvsMduvFAoLqFQ+58+X0IKP65VCueT5CJWLS4"
        "1GvVEo+kv14rniaQDHX4uTtRY4Qdxxmihp9i2MgkNxhJx2xMDBTbdBUQu7TZ8ORuAw/D2f3VnCSagV"
        "etwPYX0Lp1PitpHPL0UAabgtHHN70uTeGaq/cz0wxNmbmh4krmb0ZGT0KHXyAe/PuDYlTepB4gyodX"
        "BY239S+DY1vUn09og326ZErVzW7oPEYxneyB7xn8zUsoPqMmh1WbYFjW9bKt7Q1uv5X8i8Ycq794b7"
        "f6nx5f3aFPyCtl6v/ZcFV6a9+55Z6vtnafFLP9fF/nq92cjJmnhw/jeFTfIfCv5DwV8dPfj8Q2HT85"
        "T8P/bRj0Sa2TvbIlEA11+jv1f/H/mD"
    ),
    "infix": (
        "eNqtVL1v00AUf4nbKrQdIrIgKhVLMLSiON9NUpa2ogwoA/2YEJJzsS+2qXMX2ZfQICQ6MHTsf4OQGP"
        "oHMDOxItZKCBYkyjm5a+yD8CH1JPvn97v73bt77/m92mk+TKdSIIcGb2BiAWwK1GfjXB0y/L0A8zDH"
        "7ZnYOhXPUknMCD4ldNPGgZZEyE50s/H5XBJvQBLjuuisPaHr3U7isVh+upjUpf9RJ1Heb+8Ts2f+w5"
        "+M+WOh+5ge2yregSTKGO5y3Rxc3YjOc53fXMZV3qsq+KcKvyV4O/drnuVzMyLmX0fFkY3szOfaF2P7"
        "rZmzTg14hAbIpIFjsn7/OSIoRAPPDIeEuaGLPLNJLeTvEMcj2HQwwQFiGFxKD82R8AhoYHsEBUOz0y"
        "cW8yjhPpe0+/qopgGOeD7rUdw5NjmecGxN0gypF3uQermcWlq8NeKi+qlnJ/eIuLXoUbiozvUYN/pX"
        "4HjvTDM/tARuCozmlpU6+X5xQeP5v8yhyPeCUs/yNzwR8/PC3hf49cd4v1Z6SmKbHjnEwYbebD7Qi3"
        "WjYJRhi9gB9Wx9pViq1AqNWmNNv9tzKH+3qc84+Cwyun7EtVGIbZ0SPaiWSvVizVrVLR8RRx/gIORh"
        "F5vqKy5jvXAjn0fj3Q2HUsfHIe0HFjYs2s0zSn2L55bkfX/QvdcL6DNsMd2uFwplVKmu28UKKtu4XS"
        "9UK5aNULXU6HTanULJbrRL66VVAMMeknDYBcMhfcNFoTtmWAAGds1OgLrYdO2YBQbDR2y0CnU9C4wA"
        "+wE1e8jmxeNAdKwuJnxB6PJdGGpfyX+0MEnn5ENg67LvjtdmlHxf4883XiNSJvMqcQWS/SOj+M+Jvd"
        "NK3Ujc/81542NJcFI/rR+B0o/kWFX0oCXxQFmvnr8c692Jfq8pfX6K/4bQSreXfVhL9mFN8S/7wrbg"
        "5Py50J8LIrv45/jtCq6g8FL/fkr8JT6J+Y6Pd+Ki9l/y9xMvjszN"
    ),
    "nodynsym": (
        "eNqtVM1u00AQXsdtFdoeItJDRavWEhxSKI7jJE1SLoBaWqEcaE+Ii9l4N7bB3o3sTWgQEn0EHqMPgM"
        "S1D8CBE+LIBfEACC5IlHWzm9iG8CN1JPvLfJ5vd3ZmMy932/dyigKkqeANmHgA3Bb4YSbJNUGevxfA"
        "PJjj/kwiLounShrzgleEbpotqWkEhYluNvm9mMZCOjyli3MtCV3pahqP5TkX07rcP+okyvMdfmJo5j"
        "/2kzV/IHSvcyM/i6sgjbKGB1w3By7O4nwu85PLuspz1QW/Wvy1n/K5EhPz55kVYj//ufGlaL/SwX04"
        "gBYNHYv1+88ggREceFY0JMyNXOhZbWpDf5c4HsGWgwkOIcOAhsgjMBxa3T6xmUcJ32NFvbUsevOY98"
        "ng6HLcSfRdeX4IlBdrysri+jkXx5cKk3yX+LMZ1zHBSfuorl8/Va33Gjg+jDHm1jL9/X52RpN9G9de"
        "9GlBuMsCZwX64vu88PcEfv0xWm8/N6UhbY88xeG21m7vaJWmbuhVcIegkHpIK1XMWsNoNVqb2o2eQ/"
        "m7Q33GwWexE/gx14ERRholWlg3zWalYW9otg+Jow1wGPGyikW1kstYL9oul+Fodd2h1PFxRPuhjXWb"
        "BmVGqW/zfpGy7w+Cm72QPsE201DTMKqwVt9ClRqsItxpGvWajSCsm61ut9M1TNTqmFvmBgD60ZBEww"
        "DoDunrLoxcoCPOsBDo2LW6IQyw5aKEB3SGj9h5FAw8G+gh9kNq9SDil8MBcVoBJjwgcvkqDHYu5P4v"
        "TNo5+SFwfzwvR7H5TL8v8ecbvyNSJvsq8RpI/++zd7Ao1s5l7o3Evd/km7QVwUn9tDkCMnNE2kZG/y"
        "6Xxp1MfDb/amLmpua0mpnPU/ZvCa0c/+P5qabnp5rZX657V3Dy+4nQnwji4eKf63cgOCPDS/3bKfWX"
        "+Cixd9KYOCj6S/9+AoYBu0A="
    ),
    "trunc": (
        "eNqtUsFu00AQHSdpFaU9RKSHilatJS4pFMdxkiYpF5BaQCgHyA+YtXdjG+zdaL0JTYVEP4GPQeLar0"
        "AcuSA+AHFCoqyTNbGDKhWJlXaf5u3M7My8fXc6eFzQNEhXET7C0gJ4qPBzKcv1oCzPDajAurRLGb9V"
        "vNTyWFa8puKuW1vFPEJ1GbeWva/lsZp3z8UltdZVXP1OHi/SPjfzcYUbxqWY9jf8KnDpH95LZ/5cxX"
        "0oLOxV3IU8pjN8IePW4f+tpJ5bsvN0rmlfHcXv1v7WM923E6Iyr6ya2OVv3e81970Bz9AU2Yx7tphM"
        "3iCKYjQN7HhGhR/7KLAHzEXhKfUCSmyPUMKRIMA4DijiM3s0oa4IGJVv7BQfbCttXkqdTIm+xJOM7t"
        "r5ELS3e9rO5v6cS/zr1WW9W3IfJnPMcOn6Uty/e1m0P+lwMUww4fZW9P15dcWyuv2ZvdJpQ5nbCtcU"
        "huq+ouwnCn/8WuR7WrhGkEFAXxN+rA8GJ3qzZ5hGCx5RzFmA9XrTanfNfrd/qN8be0yeDguFhFAkRh"
        "QmnINignVGdd6xrF6z6x7oboiop08Jj+VYVVK97gsxjo8bDbTIbniMeSGJ2YS7xHBZ1BCMha7UizbC"
        "cBrdH3P2irhCxz3TbKF25wg326iFidMzO20XI9Sx+qORMzIt3HesI+sAwMAzGs8iMDw6MXwU+wtGcD"
        "CIb484iojt44wFhiBnYu6FosAFg5OQM3uMsPwcHiRlRYRKh9iXWQRybvzPfwOlWapB"
    ),
    "genx": (
        "eNqtVM1u00AQXsdtFdoeKtJDRatiCQ6pKI7jJG1SLgWlqEI50J6qXszG3tgu9m603gSCkOgj8Bh9AC"
        "SuPXLgwAnxAjwCXJAo62a3sReFH6kj2V9mPN/s7nybebPXeVzQNCBNB+/BxANgV+CXmWysCYr8vQDm"
        "wRz3ZzJ5Kp5reSyKuCZ402xZzyNYmvBms99LeVzKp+d46V7Lgle+k8dTec7FPK/wjzyJ8nyHX5k38x"
        "/ryZ4/Fbx3hbGv4hrIo+zhAefNgeuzdD83+cllX+W5tkR8rfS7nvK5lfat2L6Kn36oH5fctyZ4AofQ"
        "IdR32GDwAmKYwGHoJCPMgiSAodMhLoz2sB9i5PgIIwoZOgKEeiGGdOT0BthlIcFAW9UfrAhtnnGdLI"
        "4Bx3ZGd+3VIdBer2uri7cvY2l+eWmy32X+bKZ9zMSkGeD08Fx3Pu8KTGPrir4/Li5IVrer3gudFoS7"
        "InBWYCS+zwt/X+C3n+N6+4UpgnRC/BzRHaPTaRvVpmmZNfAQe5SEnlGu2vVtq7Xd2jTu9X3C310SMQ"
        "4RS504SmNdmCDPINigDdtuVrfdDcONIPaNIaIJ76ooapQDxvrJTqUCx9VNnxA/QgkZUBeZLokrjJDI"
        "5XrhShQN4/t9Sk6QywyvaVk1WG9sedU6rHmo27QaddeDsGG3er1uz7K9VtfesjcAML0RTkYxMH08MA"
        "OYBOMIo8BEgdOjMEZO4GU8YDL0kl1mwTh0gUlRRInThx6/Gz5ItxUjzBOSgFdhsHst939hIufkRyGv"
        "my5yi4reN/jznd8RSZO6SrwL8v979Q6WRO2Ccm8iZX2g1JG2KmKSP22OAGWOSNtQ+J8KeWwr+er+a5"
        "mZm5vTujKfp6zfElw5/q/mp56fn7qyvqz7SMTk9zPBPxOBo8U/9+9AxCwlLvkfp/Rf4nFm7awxcVDv"
        "L/r9AiqCu1o="
    ),
    "index0": (
        "eNqlVMtu00AUHcdtFdouItJFRavWEixSKI7jJE1SNoBaWqEsaFeIjZl4Jrap7YnsSaAIiX4Cn9EPQGLb"
        "D2DBCrFkg/gABBskyrieae2BFKpeaXx0j++Z17Hv683ug4KiABEqeAfOMgDucvw0keXaoMieM2AaTLF8"
        "IlMn45GSxyLnFa4bF3NqHkHpTDeZfV/OYylfntMle61wXeV6Hg/EOWfzusJ/6gSK8+1+oWjiAuuJO3/E"
        "dW8LaS7jIsijuMMdppsCF48mG1fZCRfLf/qT8HMSD86pF+NaQkyf7KyU5MWvrW9l+40OHsIRtEjkWHQ4"
        "fA5DGMORZ8X7IXVjF3pWl9jQ3wwdL8SWg0McQYpTDR55vuUSspeutaDemefePGU+GQxdhhsZ35WXu0B5"
        "taQszC6fcEl9pXS23zk2VpN7LOXPlsRndfnmkWp91MDBboIJtyT5+/P4mGR9O7177tMMT+c5TnL0+ftp"
        "nm9x/P4rnW+7MMaorhfu4Whd63Y3tFpbN/Q6uBeiiHhIq9TMRsvotDqr2q2BQ9izR3zKwKdJEvgJ14Mx"
        "RhoJtahpmu1ay17RbB+GjjbCUewxPp1Uq7iUDuL1ahWms+sOIY6PYzKMbKzbJKhSQnyb+RVWfX8U3B5E"
        "5Bm2qYbahlGHjeYaqjVgHeFe22g2bARh0+z0+72+YaJOz1wzVwDQ0X4Y7wdAd8Kh7sLYTRkaAR27Vj+C"
        "AbZclMmATvELelIFA88GeoT9iFgDiJAXOiDZVoBDVhC7bBYKe+CyoXAPC5KvArdP+2VaW5T8vsLGD/aN"
        "CJnwVeANkP/v5W+wzOcuSN+NwK2/7DcbC5wT+nF9BEh9RMSKpP9QyOOGVC/vv57pubk+rUr9ecz6Ha4V"
        "7f+0f6r5/qlK64t573NOvD/k+kNOPJ49//52OGdIvNC/H3P/Ap9k1s4G5QdF//DvN24jue8="
    ),
    "index0_expected": (
        "eNqlVM1u00AQXtttFdoeItJDRavWEhxSKI7jJE1SLoBaWqEcaE+Ii9l4N7bB3o3sTSAIiT4Cj9EHQOLa"
        "B+DACXHkgngABBckyrrZbW2XUBAjrT/N7Hz7M996Xm137qmKAqRp4C048wC4LfDjVDrWAgX+nQOzYIb7"
        "U6m8PB4pWSyIuCJ4k2xByyIonvGm0/OlLBaz6Rlectay4JWvZvFA3nM+y1P/kidR3m//M0NT/7CfrPkD"
        "wXujjv08LoMsyhrucd4M+HdL9r3MbyjrV7ggvyHyl0vn9ZTjShKYPTlZMfELX5pfS85rA9yHQ2jTyLXZ"
        "YPAMEhjDoW/HI8K82IO+3aEODLaJ6xNsu5jgCDIMaIR8AqOR3RsQh/mU8D2WtFuLQpvHXCeTo8dxK6W7"
        "8mIfKC9XlKX51ZNYkl8unp13gY/1pI7F83f+pK1eP9LsDzo42E8wia3k9P1xfEzTup3WXug0J9xFgdMC"
        "AzE/K/wdgd9+jtfbVScUvuOTpzja1DudLb3aMkyjBu4QFFEf6eWqVW+a7WZ7Xb/Rdyn/dmnAOAQsccIg"
        "iXVhjJFOiR41LKtVbTpruhNA4upDHMW8rGJRvewx1o83KxU4Xt1wKXUDHNNB5GDDoWGFURo4XC9SCYJh"
        "eLMf0SfYYTpqmWYN1hsbqFqHNYS7LbNRdxCEDavd63V7poXaXWvDWgPAQCMSj0JguGRgeDD2xhEWAQN7"
        "di+CIbY9lPKAwfBzdpIFQ98BRoSDiNp9iPjjcEFyrBATnhB7fBUGu+B/TREaqjldJe6e9stxbiGn9yU+"
        "vvM3ImlSV4nXQPa/z7/Bklhbzb0biTu/OW/alkRM8if1EZDrI9LWcvz3aha3cvn589dSPTfTp7Vcf56w"
        "f1twZfs/7Z9atn9quf3lundFTM4fCv6hCDyc/3P99kTMzMUl/92E+kt8lNo7bUxcFF2g3y9OGbss"
    ),
    "hidden": (
        "eNqtVTFv00AUPtttFdoOFe1QEdRagqGF4jhO0iSFAVCLIpSBdmQxF9/FNth3kX0JFCHRHwG/BcZKLB2Y"
        "EGJmQaxICISERDk3d41tCKVSn+R8ec/vu3v3vsvL8632HVVRgDQNvAIjD4CbAn9MpGMNUOCfM2AaTHF/"
        "IpWXx30liwURVwRvnFW1LIK5EW8y/X4+i3PZ9AwvqbUleK1LWdwT6a9nszz1P3kS5fl2PjE0cYr9ZM/v"
        "Cd57dejn8SLIouzhNudNgbOzpJ7z/OSyr/JctSSuToEb83/qKZ8LSV28Xp13MfELn+tf37xbeAnuwgG0"
        "aeTarN9/DAmM4cC3413CvNiDvt2mDgy2iOsTbLuY4AgyfBoOfsIimNRQ1K4vCu0ecB1Njh7HzdS9UJ7u"
        "AOXZklKcXT6KJfkrc6PzLPBnLelzKibto7Z8ZV+zP+hgbyfBJLaU0//n4SFN63qsjdBxRriLAicFBuL9"
        "tPC7Ar/9Gq7XUscI1vbJIxxt6O32pl5uGKZRAbcIiqiP9JWyVa2bzXpzTb/acyn/7NCAcQhY4oRBEuvA"
        "GCOdEj2qWVajXHdWdSeAxNUHOIp9Hh8uqq94jPXijVIJDlc3XErdAMe0HznYcGhYYpQGDteGlIJgEF7r"
        "RfQhdpiOGqZZgdXaOipXYQXhTsOsVR0EYc1qdrudrmmhZsdat1YBMNAuiXdDYLikb3gw9oYRFgEDe3Y3"
        "giG2PZTygMG4+EdZMPQdYEQ4iKjdgwj5xAVJWSEmPCH2+CoMds7k9zEzknP0RWDreJ4Ocws5vc/x5zu/"
        "I5ImdZV4GWTnQv4Ozou11dy9kdj9S71pK4qY5I+bMyA3Z6St5vhf1Cxu5vLz9VdSMzkzx7Xc/B6zf1Nw"
        "5d/D8XzVsvNVy+0v170tYvL9geAfiEBj9t/92xYxMxeX/Ldj+i/xfmrvtL0QB0Un6PcbzizMng=="
    ),
    "duplicate": (
        "eNqtVM1u00AQ3sRtFdoeItpDRavWEhxSKI7jJE1SLoBaWqEcaE+Ii9l4N7aLvRvZm0AQEn0EHqMPgMS1"
        "D8CBE+LIBfEACC5IlHWz29irhh+pI9lf5vN8u7Mzm3m9036Qz+WANA28A2MPgLsCP02luSYo8PccmAUz"
        "3J9Kxal4kstiQfA5oZtki1oWQXGsm05/X8hiMRue0SW5loSudD2LR/Kc81ld/h91EuX5Dr4wNPUf+8ma"
        "PxK6t/mRr+IKyKKs4T7XzYDLsySfq/zksq4FhV+5gJfPtYSYPcusmPiFr41vC84bAzyEA2jTyLVZv/8c"
        "EhjDgW/HQ8K82IO+3aYODHaI6xNsu5jgCDIMaIR8AqOh3e0Th/mU8D2WtTtLojdPeZ9Mjh7H7VTfcy8P"
        "QO7Vam55fu2MS+JLxXG+i/zZSOqY4qR91tZunmj2Rx0cHSSYcKtKf3+entJ0385rL/o0J9wlgdMCA/F9"
        "Vvi7Ar//Gq23l5/QkLZPnuFoS2+3t/VK0zCNKrhHUER9pJcqVq1hthqtDf1Wz6X83aEB4xCwxAmDhOvA"
        "GCOdEj2qW1az0nDWdSeAxNUHOIp5WcWiesljrBdvlctwtLrhUuoGOKb9yMGGQ8MyozRweL9IOQgG4e1e"
        "RA+xw3TUNM0qrNU3UaUGqwh3mma95iAI61ar2+10TQu1OtamtQ6AgYYkHobAcEnf8GDsjRgWAQN7djeC"
        "IbY9lPKAwfALdhYFQ98BRoSDiNo9iPjlcEGSVogJD4g9vgqDnUu5/3Pjdo5/CNw7n5ej2ILS7yv8+cHv"
        "iJTJvkq8AbL/e/UOLoi188q9kbh7Qb5pWxac1E+aI0CZI9LWFf2HfBa3lXg1/2pq5mbmtKbM5wn7t4RW"
        "jv/z+all56em7C/XvS84+f1Y6I8F8Xj+z/XbF5yp8FL/fkL9JT5J7Z02Jg6K/tK/3y4quvg="
    ),
    "capital": (
        "eNqtVM1u00AQ3sQtCm0PEemholVrCQ4pFMdxkiYpF0AtrVAOtCfExWy8G9tg70brTSAIiT4Cj9EHQOLa"
        "B+DACXHkgngABBckyrrZbWxD+JE6kv1lPs+3OzuzmZc7nbv5XA4o08AbMPEAuCXxw0ySa4GCeM+DOXBB"
        "+DOJuCwe59JYkHxO6qbZopZGUJzoZpPfS2kspsNTujjXstSVr6TxUJ1zIa3L/6NOoTrfwSeOZv5jP1Xz"
        "+1L3Oj/2s7gC0qhquC90F8D5WZzPJXFyVVd1robkV0q/9lM9l2Ni7jSzYuwXPje/lJxXBrgHh9CmzLX5"
        "YPAUEhjBoW9HI8K9yIO+3aEODHaI6xNs72KCGeQYUIZ8AtnI7g2Iw31KxB7L2s0l2ZtHok+mQE/gdqLv"
        "uecHIPdiNbe8sHbKxfHl4iTfRfFsxHVMcMo+amvXjjX7vQ4OD2KMudVMf7+fnNBk385qL/s0L90libMS"
        "A/l9Tvq7Er/+GK+3l5/SkI5PnmC2pXc623q1ZZhGDdwmiFEf6eWqVW+a7WZ7Q7/ed6l4d2nABQQ8dsIg"
        "5rowwkinRGcNy2pVm8667gSQuPoQs0iUVS6qlz3O+9FWpQLHqxsupW6AIzpgDjYcGlY4pYEj+kUqQTAM"
        "b/QZfYwdrqOWadZgvbGJqnVYQ7jbMht1B0HYsNq9XrdnWqjdtTatdQAMNCLRKASGSwaGByNvzHAGDOzZ"
        "PQZDbHso4QGD42f8NAqGvgMMhgNG7T5E4nK4IE4rxEQERJ5YhcPuudz/+Uk7Jz8k7p3Ny3FsIdPvi+L5"
        "Ju6Ikqm+KrwK0v/77B0sybXzmXujcPc3+SZtWXJKP22OgMwcUbae0b/Lp3E7E5/Nv5aYuak5rWXm85T9"
        "21Krxv/Z/NTS81PL7K/WvSM59f1I6o8k8WDhz/Xbl5yZ4ZX+7ZT6K3yY2DtpXB4U/aV/PwGnSrsM"
    ),
    "object": (
        "eNqtVUFv0zAUdppuKlsPhe0wMbRFgsMGI03Tdm0HB0AbqlAPbEcuwY3dJJDYVeIWhpDYj4DfAsdJXHbg"
        "hBBnLogrEgIhITGc1V6TQIFJe5Lz9b28z37257w+2+rczikKkKaCl2DsAXBD4Pd8MtYEBf6cBTNgmvv5"
        "RF4W95U0FkRcEbxJVlPTCEpj3lTy/VwaS+n0FC+utS147Ytp3BPpr4ppXu4/eRLl/nY+MpQ/wXryzO8K"
        "3rvcyM/iBZBGeYbbnDcNTs/ies7xnctzlfuq83GWx6/P/a6nHOfjuni9Gj/F2C98anx5/Xb+BbgDh9Ci"
        "oWOxweARJDCCQ8+KdglzIxd6Vofa0N8ijkew5WCCQ8jwSTj4MQthXMOiem1BaHef62hwdDluJu6F8mQH"
        "KE+XlMXi8lEszl8pjfczz8dafM6JmLQP6vLlfdV6r4G9nRjj2FJG/x+HhzSp67E2QsdZ4S4InBLoi/cz"
        "wu8J/PpzNF87N0Gwjkce4nBD63Q2tUpTN/QquElQSD2krVTMWsNoNVpr2pW+Q/mzS33GwWexE/hxrAsj"
        "jDRKtLBums1Kw17VbB8SRxviMPJ4fDSptuIy1o82ymU4ml13KHV8HNFBaGPdpkGZUerbXBtS9v1hcLUf"
        "0gfYZhpqGkYV1urrqFKDVYS7TaNesxGEdbPV63V7holaXXPdXAVAR7sk2g2A7pCB7sLIHUVYCHTsWr0Q"
        "BthyUcIDOuPiH2XBwLOBHmI/pFYfIuQRB8RlBZjwhMjlszDYPZXvY3Ys5/iHwPZxPx3lFjJ6n+HjG78j"
        "kiZ1lXgJpPtC9g7OiblzmXsjsfeHepO2KGKSP6nPgEyfkbaa4X/OpXEzk5+tv5royak+rmb694T1W4Ir"
        "/x6O+6ua7q9qZn057y0Rk+8PBP9ABJrFv5/ftogZmbjkv5lw/hLvJdZO2nOxUfQP/X4BvaLMmw=="
    ),
    "local": (
        "eNqtVc9v0zAUdpptKtsOE9thYmiLBIeNH2matms7OADaUIV6YDtyCW7sJoHErhK3MITE/gj4W+A4icsO"
        "nBDizAVxRUIgJCSGs9prYigwaU9Kv76X99nP73Nfn221bxc0DUjTwUsw8gC4IfD7RDbWAEX+OQOmwRT3"
        "JzJ5Ku5reSyKuCZ446yq5xHMjXiT2ffzeZzLp+d4aa0twWtdyOOeSH81m+cV/pMnUZ5v5yNDEyfYT/b8"
        "ruC9Kwx9Fc+DPMoebnPeFDg9S+s5y08u+yrPVTvqyRS4Pv+7nvI5l9bF6zV4F1O/+Kn+5fXbhRfgDhxA"
        "h8aew/r9R5DABA4CJ9klzE98GDht6sJwi3gBwY6HCY4hwyfh4McshmkNS/q1RaHdfa6jxdHnuJm5F9qT"
        "HaA9XdaWZleOYmn+6tzoPAv8uZL2OROT9kFfubSvO+8NsLeTYhpbVvT/cXhIs7oeayN0nBHuosBJgaF4"
        "Py38rsCvP4frtQpjBGsH5CGON4x2e9MoN0zLrICbBMU0QMZq2a7WrWa9ecW43PMo/+zQkHEIWepEYRrr"
        "wAQjgxIjrtl2o1x31ww3hMQzBjhOAh4fLmqs+oz1ko1SCQ5XNz1KvRAntB+72HRpVGKUhi7XhpTCcBBd"
        "7cX0AXaZgRqWVYHV2joqV2EF4U7DqlVdBGHNbna7na5lo2bHXrfXADDRLkl2I2B6pG/6MPGHERYDE/tO"
        "N4YRdnyU8YDJuPhHWTAKXGDGOIyp04MIBcQDaVkRJjwh8fkqDHZO5fcxM5Jz9EVg63ieDnOLit5n+PON"
        "3xFJk7pKvAjyc0G9g/Ni7YJybyR2/1Bv1pZETPLHzRmgzBlpawr/cyGPm0q+Wn8lM5Nzc1xX5veY/ZuC"
        "K/8ejuernp+vurK/XPeWiMn3B4J/IAKN2b/3b1vELCUu+W/G9F/ivczeWXsuDor+od8vaubMjA=="
    ),
    "notype": (
        "eNqtVc9v0zAUdpptKtsOE9thYmiLBIeNH2matms7OADaUIV6YDtyCW7sJoHErhK3MITE/gj4W+A4icsO"
        "nBDizAVxRUIgJCSGs9prYigwaU9Kv76X99nP73Nfn221bxc0DUjTwUsw8gC4IfD7RDbWAEX+OQOmwRT3"
        "JzJ5Ku5reSyKuCZ446yq5xHMjXiT2ffzeZzLp+d4aa0twWtdyOOeSH81m+cV/pMnUZ5v5yNDEyfYT/b8"
        "ruC9Kwx9Fc+DPMoebnPeFDg9S+s5y08u+yrPVTtqzRS4Pv+7nvI5l9bF6zV4auoXP9W/vH678ALcgQPo"
        "0NhzWL//CBKYwEHgJLuE+YkPA6dNXRhuES8g2PEwwTFk+CQc/JjFMK1hSb+2KLS7z3W0OPocNzP3Qnuy"
        "A7Sny9rS7MpRLM1fnRudZ4E/V9I+Z2LSPugrl/Z1570B9nZSTGPLiv4/Dg9pVtdjbYSOM8JdFDgpMBTv"
        "p4XfFfj153C9VmGMYO2APMTxhtFubxrlhmmZFXCToJgGyFgt29W61aw3rxiXex7lnx0aMg4hS50oTGMd"
        "mGBkUGLENdtulOvumuGGkHjGAMdJwOPDRY1Vn7FeslEqweHqpkepF+KE9mMXmy6NSozS0OXakFIYDqKr"
        "vZg+wC4zUMOyKrBaW0flKqwg3GlYtaqLIKzZzW6307Vs1OzY6/YaACbaJcluBEyP9E0fJv4wwmJgYt/p"
        "xjDCjo8yHjAZF/8oC0aBC8wYhzF1ehChgHggLSvChCckPl+Fwc6p/D5mRnKOvghsHc/TYW5R0fsMf77x"
        "OyJpUleJF0F+Lqh3cF6sXVDujcTuH+rN2pKISf64OQOUOSNtTeF/LuRxU8lX669kZnJujuvK/B6zf1Nw"
        "5d/D8XzV8/NVV/aX694SMfn+QPAPRKAx+/f+bYuYpcQl/82Y/ku8l9k7a8/FQdE/9PsFuB7Mmg=="
    ),
    "protected": (
        "eNqtVc9v0zAUdpptKtsOE9thYmiLBIeNH2matms7OADaUIV6YDtyCW7sJoHErhK3MITE/gj4W+A4icsO"
        "nBDizAVxRUIgJCSGs9prYigwaU9Kv76X99nP73Nfn221bxc0DUjTwUsw8gC4IfD7RDbWAEX+OQOmwRT3"
        "JzJ5Ku5reSyKuCZ446yq5xHMjXiT2ffzeZzLp+d4aa0twWtdyOOeSH81m+cV/pMnUZ5v5yNDEyfYT/b8"
        "ruC9Kwx9Fc+DPMoebnPeFDg9S+s5y08u+yrPVUvj+hS4Pv+7nvI5l9bF6zV4F1O/+Kn+5fXbhRfgDhxA"
        "h8aew/r9R5DABA4CJ9klzE98GDht6sJwi3gBwY6HCY4hwyfh4McshmkNS/q1RaHdfa6jxdHnuJm5F9qT"
        "HaA9XdaWZleOYmn+6tzoPAv8uZL2OROT9kFfubSvO+8NsLeTYhpbVvT/cXhIs7oeayN0nBHuosBJgaF4"
        "Py38rsCvP4frtQpjBGsH5CGON4x2e9MoN0zLrICbBMU0QMZq2a7WrWa9ecW43PMo/+zQkHEIWepEYRrr"
        "wAQjgxIjrtl2o1x31ww3hMQzBjhOAh4fLmqs+oz1ko1SCQ5XNz1KvRAntB+72HRpVGKUhi7XhpTCcBBd"
        "7cX0AXaZgRqWVYHV2joqV2EF4U7DqlVdBGHNbna7na5lo2bHXrfXADDRLkl2I2B6pG/6MPGHERYDE/tO"
        "N4YRdnyU8YDJuPhHWTAKXGDGOIyp04MIBcQDaVkRJjwh8fkqDHZO5fcxM5Jz9EVg63ieDnOLit5n+PON"
        "3xFJk7pKvAjyc0G9g/Ni7YJybyR2/1Bv1pZETPLHzRmgzBlpawr/cyGPm0q+Wn8lM5Nzc1xX5veY/ZuC"
        "K/8ejuernp+vurK/XPeWiMn3B4J/IAKN2b/3b1vELCUu+W/G9F/ivczeWXsuDor+od8v06/Mnw=="
    ),
    "internal": (
        "eNqtVc9v0zAUdpptKtsOE9thYmiLBIeNH2matms7OADaUIV6YDtyCW7sJoHErhK3MITE/gj4W+A4icsO"
        "nBDizAVxRUIgJCSGs9prYigwaU9Kv76X99nP73Nfn221bxc0DUjTwUsw8gC4IfD7RDbWAEX+OQOmwRT3"
        "JzJ5Ku5reSyKuCZ446yq5xHMjXiT2ffzeZzLp+d4aa0twWtdyOOeSH81m+cV/pMnUZ5v5yNDEyfYT/b8"
        "ruC9Kwx9Fc+DPMoebnPeFDg9S+s5y08u+yrPVUvj2hS4Pv+7nvI5l9bF6zV4F1O/+Kn+5fXbhRfgDhxA"
        "h8aew/r9R5DABA4CJ9klzE98GDht6sJwi3gBwY6HCY4hwyfh4McshmkNS/q1RaHdfa6jxdHnuJm5F9qT"
        "HaA9XdaWZleOYmn+6tzoPAv8uZL2OROT9kFfubSvO+8NsLeTYhpbVvT/cXhIs7oeayN0nBHuosBJgaF4"
        "Py38rsCvP4frtQpjBGsH5CGON4x2e9MoN0zLrICbBMU0QMZq2a7WrWa9ecW43PMo/+zQkHEIWepEYRrr"
        "wAQjgxIjrtl2o1x31ww3hMQzBjhOAh4fLmqs+oz1ko1SCQ5XNz1KvRAntB+72HRpVGKUhi7XhpTCcBBd"
        "7cX0AXaZgRqWVYHV2joqV2EF4U7DqlVdBGHNbna7na5lo2bHXrfXADDRLkl2I2B6pG/6MPGHERYDE/tO"
        "N4YRdnyU8YDJuPhHWTAKXGDGOIyp04MIBcQDaVkRJjwh8fkqDHZO5fcxM5Jz9EVg63ieDnOLit5n+PON"
        "3xFJk7pKvAjyc0G9g/Ni7YJybyR2/1Bv1pZETPLHzRmgzBlpawr/cyGPm0q+Wn8lM5Nzc1xX5veY/ZuC"
        "K/8ejuernp+vurK/XPeWiMn3B4J/IAKN2b/3b1vELCUu+W/G9F/ivczeWXsuDor+od8vyKnMnQ=="
    ),
}


def identity_env():
    env = os.environ.copy()
    for role in ("AUTHOR", "COMMITTER"):
        env["GIT_%s_NAME" % role] = "Mitchell"
        env["GIT_%s_EMAIL" % role] = "279121610+trimblemitch796-cell@users.noreply.github.com"
    return env


DEX_CHECKS = (
    "problems_from_dump",
    "sink_type_problems",
    "generation_result_problems",
    "generate_to_decode_problems",
    "generation_method_return_and_handler_problems",
    "strict_worker_sequence_problems",
    "native_generate_problems",
    "same_lambda_problems",
    "guarded_ctor_problems",
    "reflection_problems",
)


class JniExportPins(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="jni-pins-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def apk(self, fixture, entries=None):
        """Build an APK holding the named fixtures; entries maps APK paths to fixture names."""
        if entries is None:
            entries = {NATIVE_ENTRY: fixture}
        apk = self.tmp / (fixture + ".apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dex\n035\0")
            for name, lib in entries.items():
                z.writestr(name, zlib.decompress(base64.b64decode(ELF_FIXTURES[lib])))
        return apk

    def run_main(self, apk):
        # Isolate the real native checks from the unrelated DEX dump and its checks.
        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(calls, "trusted_dexdump", return_value=("unused", None)))
            stack.enter_context(mock.patch.object(calls, "dexdump_text", return_value=""))
            for name in DEX_CHECKS:
                stack.enter_context(mock.patch.object(calls, name, return_value=[]))
            stack.enter_context(contextlib.redirect_stdout(output))
            code = calls.main(["--apk", str(apk)])
        return code, output.getvalue()

    def test_only_expected_jni_export_passes(self):
        apk = self.apk("honest")
        self.assertEqual(calls.native_jni_export_problems(apk), [])
        self.assertEqual(self.run_main(apk), (0, "GUARD-CALLS VERIFY OK\n"))

    def assert_rejected(self, fixture, symbols, entries=None, entry=NATIVE_ENTRY):
        apk = self.apk(fixture, entries)
        expected = ["%s exports Java_ symbols %s, expected only LocalEngine.generate" % (entry, symbols)]
        self.assert_problems(apk, expected)

    def assert_problems(self, apk, expected):
        self.assertEqual(calls.native_jni_export_problems(apk), expected)
        self.assertEqual(self.run_main(apk), (1, "".join("GUARD-CALLS VERIFY FAIL: " + e + "\n" for e in expected)))

    def test_extra_jni_export_fails(self):
        self.assert_rejected("extra", [EXPECTED, EXTRA])

    def test_zero_jni_exports_fails(self):
        self.assert_rejected("zero", [])

    def test_jni_overload_of_expected_name_fails(self):
        # J5: the expected name must match exactly, not as a prefix.
        self.assert_rejected("overload", [OVERLOAD])

    def test_expected_name_with_trailing_character_fails(self):
        # Pluto (1): a single export that extends the expected name is still not the expected name.
        self.assert_rejected("genx", [GENX])

    def test_other_package_with_same_method_suffix_fails(self):
        # J16: the expected name must match exactly, not as a suffix.
        self.assert_rejected("evilpkg", [EVIL_PKG])

    def test_weak_extra_jni_export_fails(self):
        # J10: a WEAK Java_ export counts, not only GLOBAL ones.
        self.assert_rejected("weak", [EXPECTED, WEAK_EXTRA])

    def test_bad_x86_64_library_beside_clean_arm64_fails(self):
        # J9 and J18: every libshai_local.so is checked, and arm64-v8a is written first.
        self.assert_rejected(
            "multi_abi", [EXPECTED, EXTRA],
            entries={NATIVE_ENTRY: "honest", X86_64_ENTRY: "x64extra"}, entry=X86_64_ENTRY,
        )

    def test_bad_x86_64_library_before_clean_arm64_fails(self):
        # SHAI F1: the verifier reads libraries in zip order; check every one, not only the last.
        entries = {X86_64_ENTRY: "x64extra", NATIVE_ENTRY: "honest"}
        apk = self.apk("multi_abi_reversed", entries)
        forward = self.apk("multi_abi_forward", {NATIVE_ENTRY: "honest", X86_64_ENTRY: "x64extra"})
        with zipfile.ZipFile(apk) as z:
            self.assertEqual(z.namelist(), ["classes.dex", X86_64_ENTRY, NATIVE_ENTRY])
        with zipfile.ZipFile(forward) as z:
            self.assertEqual(z.namelist(), ["classes.dex", NATIVE_ENTRY, X86_64_ENTRY])
        expected = ["%s exports Java_ symbols %s, expected only LocalEngine.generate" % (X86_64_ENTRY, [EXPECTED, EXTRA])]
        self.assert_problems(apk, expected)

    def test_bad_library_at_any_position_among_three_libraries_fails(self):
        # A bad library is rejected whether it is first, in the middle or last in zip order.
        # The verifier reads every lib/<abi>/libshai_local.so, including riscv64, and does not
        # check the library's machine, so the existing clean and bad fixtures serve as data here.
        third = "lib/riscv64/libshai_local.so"
        order = [NATIVE_ENTRY, X86_64_ENTRY, third]
        cases = (
            ("first", ["extra", "honest", "honest"], NATIVE_ENTRY),
            ("middle", ["honest", "x64extra", "honest"], X86_64_ENTRY),
            ("last", ["honest", "honest", "x64extra"], third),
        )
        for position, libs, bad in cases:
            with self.subTest(position=position):
                apk = self.apk("three_libraries", dict(zip(order, libs)))
                with zipfile.ZipFile(apk) as z:
                    self.assertEqual(z.namelist(), ["classes.dex"] + order)
                expected = ["%s exports Java_ symbols %s, expected only LocalEngine.generate" % (bad, [EXPECTED, EXTRA])]
                self.assert_problems(apk, expected)

    def test_x86_64_only_bad_library_fails(self):
        # J18: x86_64 is a supported shaiAbi, so an x86_64-only APK is checked too.
        self.assert_rejected("x64extra", [EXPECTED, EXTRA], entries={X86_64_ENTRY: "x64extra"}, entry=X86_64_ENTRY)

    def test_defined_jni_export_at_dynsym_index_zero_fails(self):
        # SHAI F2 / J7: every dynamic symbol is read, including index 0, even in a malformed library.
        self.assert_rejected("index0", ["Java_evil_hook", EXPECTED])

    def test_expected_jni_export_only_at_dynsym_index_zero_passes(self):
        # J7: the expected export at index 0 still counts.
        apk = self.apk("index0_expected")
        self.assertEqual(calls.native_jni_export_problems(apk), [])
        self.assertEqual(self.run_main(apk), (0, "GUARD-CALLS VERIFY OK\n"))

    def test_hidden_extra_jni_export_fails(self):
        # J11: a hidden (STV_HIDDEN) defined Java_ symbol still counts.
        self.assert_rejected("hidden", [EXPECTED, EXTRA])

    def test_extra_jni_symbol_with_other_binding_type_or_visibility_fails(self):
        # A defined Java_ symbol counts for LOCAL binding, STT_NOTYPE, and PROTECTED and INTERNAL visibility.
        for fixture in ("local", "notype", "protected", "internal"):
            with self.subTest(fixture=fixture):
                self.assert_rejected(fixture, [EXPECTED, EXTRA])

    def test_duplicate_expected_jni_export_fails(self):
        # J17: duplicate symbols are not deduplicated; exactly one expected export is allowed.
        self.assert_rejected("duplicate", [EXPECTED, EXPECTED])

    def test_expected_jni_export_with_different_case_fails(self):
        # The expected name is compared case-sensitively.
        self.assert_rejected("capital", [EXPECTED.replace("LocalEngine_generate", "LocalEngine_Generate")])

    def test_extra_jni_object_symbol_fails(self):
        # An STT_OBJECT defined Java_ symbol also counts.
        self.assert_rejected("object", [EXPECTED, EXTRA])

    def test_32_bit_library_fails(self):
        # J14: a library that is not 64-bit ELF is rejected, not skipped.
        apk = self.apk("arm32extra", {ARM32_ENTRY: "arm32extra"})
        self.assert_problems(apk, ["%s is not a 64-bit ELF library" % ARM32_ENTRY])

    def test_undefined_jni_import_is_not_an_export(self):
        # An undefined (imported) Java_ symbol is not an export, so this library passes.
        apk = self.apk("undef")
        self.assertEqual(calls.native_jni_export_problems(apk), [])
        self.assertEqual(self.run_main(apk), (0, "GUARD-CALLS VERIFY OK\n"))

    def test_java_marker_not_at_start_is_not_a_jni_export(self):
        # Hope (a): only symbols that start with Java_ count, so hook_Java_x is ignored.
        apk = self.apk("infix")
        self.assertEqual(calls.native_jni_export_problems(apk), [])
        self.assertEqual(self.run_main(apk), (0, "GUARD-CALLS VERIFY OK\n"))

    def test_library_without_dynamic_symbol_table_fails(self):
        # Hope (c): a library with no .dynsym section is rejected, not treated as OK.
        apk = self.apk("nodynsym")
        self.assert_problems(apk, ["%s %s" % (NATIVE_ENTRY, NO_DYNSYM)])

    def test_truncated_library_is_not_accepted(self):
        # Hope (b): a truncated library raises instead of being reported as OK.
        apk = self.apk("trunc")
        with self.assertRaises(struct.error):
            calls.native_jni_export_problems(apk)
        with self.assertRaises(struct.error):
            self.run_main(apk)


def _elf_sections(data):
    """[(section header file offset, name, unpacked section header)] of a 64-bit ELF."""
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    base = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        s = struct.unpack_from("<IIQQQQIIQQ", data, off)
        out.append((off, data[base + s[0]:data.index(b"\0", base + s[0])], s))
    return out


def _with_decoy_sections(carrier, donor):
    """Copy of carrier whose .dynsym/.dynstr section headers point at donor's appended tables.

    The dynamic loader ignores section headers and still reads carrier's own tables
    through PT_DYNAMIC (DT_SYMTAB, DT_STRTAB).
    """
    data = bytearray(carrier)
    headers = {name: off for off, name, s in _elf_sections(carrier)}
    sources = {name: s for off, name, s in _elf_sections(donor)}
    for name in (b".dynsym", b".dynstr"):
        src = sources[name]
        while len(data) % 8:
            data.append(0)
        new_off = len(data)
        data += donor[src[4]:src[4] + src[5]]
        struct.pack_into("<Q", data, headers[name] + 24, new_off)
        struct.pack_into("<Q", data, headers[name] + 32, src[5])
    return bytes(data)


def _without_pt_dynamic(library):
    """Copy of library whose PT_DYNAMIC program header is changed to PT_NULL."""
    data = bytearray(library)
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    changed = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if struct.unpack_from("<I", data, off)[0] == 2:
            struct.pack_into("<I", data, off, 0)
            changed += 1
    assert changed == 1
    return bytes(data)


class DynamicSymbolTablePins(unittest.TestCase):
    """The JNI export check must read the tables the dynamic loader reads (PT_DYNAMIC)."""

    apk = JniExportPins.apk
    run_main = JniExportPins.run_main
    assert_problems = JniExportPins.assert_problems

    def setUp(self):
        JniExportPins.setUp(self)
        self.libs = {k: zlib.decompress(base64.b64decode(v)) for k, v in ELF_FIXTURES.items()}

    def apk_bytes(self, label, lib):
        apk = self.tmp / (label + ".apk")
        with zipfile.ZipFile(apk, "w") as z:
            z.writestr("classes.dex", b"dex\n035\0")
            z.writestr(NATIVE_ENTRY, lib)
        return apk

    def test_valid_library_with_consistent_tables_passes(self):
        apk = self.apk_bytes("valid", self.libs["honest"])
        self.assertEqual(calls.native_jni_export_problems(apk), [])
        self.assertEqual(self.run_main(apk), (0, "GUARD-CALLS VERIFY OK\n"))

    def test_decoy_dynsym_sections_hiding_extra_export_fail(self):
        # The "extra" library exports LocalEngine_extra through DT_SYMTAB, but its section
        # headers named .dynsym/.dynstr point at the honest library's clean tables.
        crafted = _with_decoy_sections(self.libs["extra"], self.libs["honest"])
        apk = self.apk_bytes("decoy", crafted)
        self.assert_problems(apk, [
            "%s has inconsistent dynamic symbol tables: its .dynsym section does not match DT_SYMTAB" % NATIVE_ENTRY,
        ])

    def test_decoy_dynsym_sections_on_clean_library_fail(self):
        # The reverse: clean dynamic tables, section headers pointing at the "extra" tables.
        crafted = _with_decoy_sections(self.libs["honest"], self.libs["extra"])
        apk = self.apk_bytes("reverse_decoy", crafted)
        self.assert_problems(apk, [
            "%s has inconsistent dynamic symbol tables: its .dynsym section does not match DT_SYMTAB" % NATIVE_ENTRY,
        ])

    def test_library_without_pt_dynamic_fails(self):
        apk = self.apk_bytes("no_pt_dynamic", _without_pt_dynamic(self.libs["honest"]))
        self.assert_problems(apk, [
            "%s dynamic symbol tables cannot be read: it has no PT_DYNAMIC segment" % NATIVE_ENTRY,
        ])

    def test_library_without_dt_symtab_fails(self):
        data = bytearray(self.libs["honest"])
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        changed = 0
        for i in range(e_phnum):
            if struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0] != 2:
                continue
            dyn_off = struct.unpack_from("<Q", data, e_phoff + i * e_phentsize + 8)[0]
            dyn_size = struct.unpack_from("<Q", data, e_phoff + i * e_phentsize + 32)[0]
            for off in range(dyn_off, dyn_off + dyn_size, 16):
                if struct.unpack_from("<q", data, off)[0] == 6:
                    struct.pack_into("<q", data, off, 0x15)  # DT_DEBUG, ignored by the loader
                    changed += 1
        self.assertEqual(changed, 1)
        apk = self.apk_bytes("no_dt_symtab", bytes(data))
        self.assert_problems(apk, [
            "%s dynamic symbol tables cannot be read: its PT_DYNAMIC segment has no DT_SYMTAB or no DT_STRTAB"
            % NATIVE_ENTRY,
        ])

    def dyn_tags(self, data):
        """{tag: (file offset of the entry, value)} of the PT_DYNAMIC segment."""
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if struct.unpack_from("<I", data, off)[0] == 2:
                dyn_off = struct.unpack_from("<Q", data, off + 8)[0]
                dyn_size = struct.unpack_from("<Q", data, off + 32)[0]
                tags = {}
                for entry in range(dyn_off, dyn_off + dyn_size, 16):
                    tag, value = struct.unpack_from("<qQ", data, entry)
                    if tag == 0:
                        break
                    tags[tag] = (entry, value)
                return tags
        raise AssertionError("fixture has no PT_DYNAMIC segment")

    def assert_unreadable(self, label, lib, reason):
        apk = self.apk_bytes(label, lib)
        self.assert_problems(apk, ["%s dynamic symbol tables cannot be read: %s" % (NATIVE_ENTRY, reason)])

    def test_truncated_program_header_table_fails(self):
        # Gemini point 2: the program header table must lie inside the file.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<Q", data, 32, len(data) - 100)  # e_phoff, table runs past EOF
        self.assert_unreadable("short_phdrs", bytes(data), "its program header table is truncated")
        data = bytearray(self.libs["honest"])
        struct.pack_into("<H", data, 56, 60000)  # e_phnum, table runs past EOF
        self.assert_unreadable("many_phdrs", bytes(data), "its program header table is truncated")

    def test_truncated_gnu_hash_table_fails(self):
        # Gemini point 2: the DT_GNU_HASH bloom filter, buckets and chains must lie inside the file.
        honest = self.libs["honest"]
        gnu_off = self.dyn_tags(honest)[0x6FFFFEF5][1]
        self.assertEqual(gnu_off, 0x248)
        data = bytearray(honest)
        struct.pack_into("<I", data, gnu_off + 8, 0x10000000)  # bloom_size
        self.assert_unreadable("gnu_bloom", bytes(data), "the DT_GNU_HASH bloom filter and buckets are truncated")
        nbuckets, symoffset, bloom_size = struct.unpack_from("<III", honest, gnu_off)
        chains_off = gnu_off + 16 + bloom_size * 8 + nbuckets * 4
        # Point the only bucket at a symbol whose chain word lies past the end of the file.
        data = bytearray(honest)
        struct.pack_into("<I", data, gnu_off + 16 + bloom_size * 8, symoffset + len(honest) // 4)
        self.assert_unreadable("gnu_chains", bytes(data), "the DT_GNU_HASH chains are truncated")

    def test_truncated_sysv_hash_table_fails(self):
        # Gemini points 2 and 3: a DT_HASH table (header, buckets and chains) must lie inside the file.
        data = bytearray(self.with_sysv_hash(self.libs["honest"], 3))
        self.assertEqual(calls.native_jni_export_problems(self.apk_bytes("sysv_ok", bytes(data))), [])
        struct.pack_into("<II", data, 0x2B4, 1, 0x40000000)  # nchain far beyond the file
        self.assert_unreadable("sysv_nchain", bytes(data), "the DT_HASH table is truncated")

    def test_sysv_hash_with_zero_symbols_fails(self):
        # Gemini point 3: a DT_HASH nchain of 0 is refused, like a DT_GNU_HASH that counts no symbols.
        data = bytearray(self.libs["honest"])
        entry, gnu_off = self.dyn_tags(data)[0x6FFFFEF5]
        struct.pack_into("<q", data, entry, 4)
        struct.pack_into("<II", data, gnu_off, 1, 0)
        self.assert_unreadable("sysv_zero", bytes(data), "its dynamic symbol table has no entries")

    def test_gnu_hash_with_zero_symbols_fails(self):
        # A DT_GNU_HASH with symoffset 0 and empty buckets counts no symbols, not even the null symbol.
        data = bytearray(self.libs["honest"])
        gnu_off = self.dyn_tags(data)[0x6FFFFEF5][1]
        nbuckets = struct.unpack_from("<I", data, gnu_off)[0]
        bloom_size = struct.unpack_from("<I", data, gnu_off + 8)[0]
        struct.pack_into("<I", data, gnu_off + 4, 0)  # symoffset
        for i in range(nbuckets):
            struct.pack_into("<I", data, gnu_off + 16 + bloom_size * 8 + i * 4, 0)
        self.assert_unreadable("gnu_zero", bytes(data), "its dynamic symbol table has no entries")

    def test_big_endian_library_fails(self):
        # The checker reads little-endian fields only, so a big-endian ELF64 library is refused.
        data = bytearray(self.libs["extra"])
        data[5] = 2  # EI_DATA = ELFDATA2MSB
        apk = self.apk_bytes("big_endian", bytes(data))
        self.assert_problems(apk, ["%s is not a little-endian ELF library" % NATIVE_ENTRY])

    def test_invalid_section_name_table_index_fails(self):
        # An e_shstrndx outside the section headers is refused with a problem entry, not an IndexError.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<H", data, 62, 999)
        apk = self.apk_bytes("shstrndx", bytes(data))
        self.assert_problems(apk, ["%s has an invalid section header string table index" % NATIVE_ENTRY])

    def dyn_entry(self, data, tag):
        """File offset of the PT_DYNAMIC entry with this tag."""
        return self.dyn_tags(data)[tag][0]

    def program_headers(self, data):
        """[(file offset, p_type)] of the program headers."""
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        return [(e_phoff + i * e_phentsize, struct.unpack_from("<I", data, e_phoff + i * e_phentsize)[0])
                for i in range(e_phnum)]

    def section_header(self, data, name):
        """File offset of the section header with this name."""
        for off, sec_name, s in _elf_sections(data):
            if sec_name == name:
                return off
        raise AssertionError("fixture has no %s section" % name.decode())

    def with_sysv_hash(self, data, nchain):
        """Copy of data whose spare DT_FLAGS entry becomes DT_HASH, with a DT_HASH table of nchain symbols."""
        data = bytearray(data)
        struct.pack_into("<qQ", data, self.dyn_entry(data, 30), 4, 0x2B4)  # DT_HASH at .eh_frame_hdr
        struct.pack_into("<II", data, 0x2B4, 1, nchain)  # nbucket, nchain
        struct.pack_into("<" + "I" * (1 + nchain), data, 0x2B4 + 8, *([0] * (1 + nchain)))
        return bytes(data)

    def test_disagreeing_hash_symbol_counts_fail(self):
        # D04: DT_HASH and DT_GNU_HASH must give the same symbol count.
        honest = self.libs["honest"]
        agree = self.with_sysv_hash(honest, 3)
        self.assertEqual(calls.native_jni_export_problems(self.apk_bytes("hashes_agree", agree)), [])
        self.assert_unreadable("hashes_disagree", self.with_sysv_hash(honest, 2),
                               "DT_HASH and DT_GNU_HASH give different symbol counts")

    def test_symbol_name_outside_dt_strtab_fails(self):
        # D05: a defined symbol whose name starts at or past DT_STRSZ is refused.
        for st_name in (0x47, 0x1000):
            with self.subTest(st_name=st_name):
                data = bytearray(self.libs["honest"])
                struct.pack_into("<I", data, 0x200 + 24, st_name)  # st_name of dynamic symbol 1
                self.assert_unreadable("name_outside_%x" % st_name, bytes(data),
                                       "a symbol name is outside DT_STRTAB")

    def test_dynamic_segment_without_dt_null_fails(self):
        # D06: PT_DYNAMIC must end with DT_NULL.
        data = bytearray(self.libs["honest"])
        po, sz = None, None
        for off, p_type in self.program_headers(data):
            if p_type == 2:
                po = struct.unpack_from("<Q", data, off + 8)[0]
                sz = struct.unpack_from("<Q", data, off + 32)[0]
        changed = 0
        for off in range(po, po + sz, 16):
            if struct.unpack_from("<q", data, off)[0] == 0:
                struct.pack_into("<q", data, off, 30)
                changed += 1
        self.assertEqual(changed, 1)
        self.assert_unreadable("no_dt_null", bytes(data), "its PT_DYNAMIC segment has no DT_NULL terminator")

    def test_two_pt_dynamic_segments_fail(self):
        # D07: more than one PT_DYNAMIC segment is refused.
        data = bytearray(self.libs["honest"])
        changed = 0
        for off, p_type in self.program_headers(data):
            if p_type == 0x6474E552:  # PT_GNU_RELRO
                struct.pack_into("<I", data, off, 2)
                changed += 1
        self.assertEqual(changed, 1)
        self.assert_unreadable("two_pt_dynamic", bytes(data), "it has more than one PT_DYNAMIC segment")

    def test_pt_dynamic_offset_disagreeing_with_address_fails(self):
        # D08: the PT_DYNAMIC file offset must match its address mapped through PT_LOAD.
        data = bytearray(self.libs["honest"])
        changed = 0
        for off, p_type in self.program_headers(data):
            if p_type == 2:
                struct.pack_into("<Q", data, off + 8, 0x330)
                changed += 1
        self.assertEqual(changed, 1)
        self.assert_unreadable("dynamic_offset", bytes(data),
                               "its PT_DYNAMIC segment offset disagrees with its address")

    def test_dt_syment_other_than_24_fails(self):
        # D09: 64-bit dynamic symbol entries are 24 bytes.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<Q", data, self.dyn_entry(data, 11) + 8, 16)
        self.assert_unreadable("syment_16", bytes(data), "its DT_SYMENT is not 24")

    def test_dynsym_section_of_wrong_type_fails(self):
        # D10: the section named .dynsym must be SHT_DYNSYM.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<I", data, self.section_header(data, b".dynsym") + 4, 1)  # SHT_PROGBITS
        apk = self.apk_bytes("dynsym_progbits", bytes(data))
        self.assert_problems(apk, [
            "%s has inconsistent dynamic symbol tables: its .dynsym section is not SHT_DYNSYM" % NATIVE_ENTRY,
        ])

    def test_dynstr_section_of_wrong_type_fails(self):
        # The section named .dynstr must be SHT_STRTAB.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<I", data, self.section_header(data, b".dynstr") + 4, 1)  # SHT_PROGBITS
        apk = self.apk_bytes("dynstr_progbits", bytes(data))
        self.assert_problems(apk, [
            "%s has inconsistent dynamic symbol tables: its .dynstr section is not SHT_STRTAB" % NATIVE_ENTRY,
        ])

    def test_second_sht_dynsym_section_fails(self):
        # D11: more than one SHT_DYNSYM section is refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<I", data, self.section_header(data, b".gnu.hash") + 4, 11)  # SHT_DYNSYM
        apk = self.apk_bytes("two_sht_dynsym", bytes(data))
        self.assert_problems(apk, [
            "%s has inconsistent dynamic symbol tables: it has more than one SHT_DYNSYM section" % NATIVE_ENTRY,
        ])

    def test_library_without_dt_strsz_fails(self):
        # D14: DT_STRSZ is required to bound symbol names.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<q", data, self.dyn_entry(data, 10), 30)
        self.assert_unreadable("no_dt_strsz", bytes(data), "its PT_DYNAMIC segment has no DT_STRSZ")

    def test_library_without_hash_table_fails(self):
        # D15: without DT_HASH or DT_GNU_HASH the symbol count is unknown, so the library is refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<q", data, self.dyn_entry(data, 0x6FFFFEF5), 30)
        self.assert_unreadable("no_hash", bytes(data), "its PT_DYNAMIC segment has neither DT_HASH nor DT_GNU_HASH")

    def test_huge_program_header_offset_fails(self):
        # An e_phoff of 2**63 or more is refused with a problem entry, not an OverflowError.
        for e_phoff in (2**63, 2**64 - 1):
            with self.subTest(e_phoff=e_phoff):
                data = bytearray(self.libs["honest"])
                struct.pack_into("<Q", data, 32, e_phoff)
                self.assert_unreadable("phoff_%x" % e_phoff, bytes(data), "its program header table is truncated")

    def test_pt_load_segment_past_end_of_file_fails(self):
        # M11: a PT_LOAD whose file range runs past the end of the file is refused.
        honest = self.libs["honest"]
        loads = [off for off, p_type in self.program_headers(honest) if p_type == 1]
        self.assertEqual(len(loads), 3)
        for off in loads:
            with self.subTest(program_header=off):
                data = bytearray(honest)
                filesz = struct.unpack_from("<Q", data, off + 32)[0]
                struct.pack_into("<Q", data, off + 32, filesz + 0x100000)  # p_filesz past EOF
                self.assert_unreadable("pt_load_past_eof_%x" % off, bytes(data), "a PT_LOAD segment is truncated")

    def test_address_mapped_to_two_file_offsets_fails(self):
        # M12: a second PT_LOAD that maps the same addresses to different file offsets is refused.
        honest = self.libs["honest"]
        spare = [off for off, p_type in self.program_headers(honest) if p_type == 0x6474E551]  # PT_GNU_STACK
        first_load = [off for off, p_type in self.program_headers(honest) if p_type == 1][0]
        self.assertEqual(len(spare), 1)
        data = bytearray(honest)
        data[spare[0]:spare[0] + 56] = honest[first_load:first_load + 56]
        p_offset = struct.unpack_from("<Q", data, spare[0] + 8)[0]
        struct.pack_into("<Q", data, spare[0] + 8, p_offset + 8)
        self.assert_unreadable("ambiguous_map", bytes(data), "PT_LOAD segments have overlapping mapped pages")

    def test_gnu_hash_header_not_wholly_in_pt_load_fails(self):
        # M25: the whole 16-byte DT_GNU_HASH header must lie inside one PT_LOAD segment.
        honest = self.libs["honest"]
        first_load = [off for off, p_type in self.program_headers(honest) if p_type == 1][0]
        for inside in (4, 8, 12):
            with self.subTest(header_bytes_inside=inside):
                data = bytearray(honest)
                struct.pack_into("<Q", data, first_load + 32, 0x248 + inside)  # p_filesz ends inside the header
                self.assert_unreadable("gnu_header_cut_%d" % inside, bytes(data),
                                       "DT_GNU_HASH is outside every PT_LOAD segment")

    def test_repeated_dynamic_tag_with_different_value_fails(self):
        # M04: a PT_DYNAMIC tag repeated with a different value is refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<qQ", data, self.dyn_entry(data, 30), 0x6FFFFEF5, 0x200)  # second DT_GNU_HASH
        self.assert_unreadable("dup_tag", bytes(data),
                               "its PT_DYNAMIC segment repeats a tag with a different value")

    def test_dynstr_section_offset_or_size_mismatch_fails(self):
        # M21: the section named .dynstr must have DT_STRTAB's file offset and DT_STRSZ's size.
        honest = self.libs["honest"]
        for label, field, delta in (("offset", 24, 1), ("size", 32, -1)):
            with self.subTest(field=label):
                data = bytearray(honest)
                off = self.section_header(data, b".dynstr") + field
                struct.pack_into("<Q", data, off, struct.unpack_from("<Q", data, off)[0] + delta)
                apk = self.apk_bytes("dynstr_" + label, bytes(data))
                self.assert_problems(apk, [
                    "%s has inconsistent dynamic symbol tables: its .dynstr section does not match DT_STRTAB"
                    % NATIVE_ENTRY,
                ])

    def test_unterminated_symbol_name_fails(self):
        # M23: a symbol name with no NUL before the end of DT_STRTAB is refused.
        data = bytearray(self.libs["honest"])
        self.assertEqual(data[0x26C + 0x47 - 1], 0)
        data[0x26C + 0x47 - 1] = ord("x")
        self.assert_unreadable("unterminated_name", bytes(data), "a symbol name is outside DT_STRTAB")

    def test_small_program_header_entries_fail(self):
        # M13: program header entries smaller than 56 bytes are refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<H", data, 54, 0)  # e_phentsize
        self.assert_unreadable("phentsize_0", bytes(data), "program header entries are too small")

    def test_gnu_hash_without_buckets_fails(self):
        # M14: a DT_GNU_HASH with no buckets is refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<I", data, 0x248, 0)  # nbuckets
        self.assert_unreadable("gnu_nbuckets_0", bytes(data), "DT_GNU_HASH has no buckets")

    def test_gnu_hash_bucket_before_first_hashed_symbol_fails(self):
        # M15: a DT_GNU_HASH bucket that points before symoffset is refused.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<I", data, 0x24C, 0x10000)  # symoffset
        self.assert_unreadable("gnu_bucket_before", bytes(data),
                               "DT_GNU_HASH bucket points before its first hashed symbol")


    def test_pn_xnum_program_header_count_fails(self):
        # N02: e_phnum 0xFFFF is refused even when all program headers fit in the file.
        data = bytearray(self.libs["honest"])
        struct.pack_into("<H", data, 56, 0xFFFF)  # e_phnum = PN_XNUM
        data += bytes(0xFFFF * 56)
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        self.assertLessEqual(e_phoff + 0xFFFF * 56, len(data))
        self.assert_unreadable("pn_xnum", bytes(data), "its program header count is stored in section header 0")

    def test_truncated_section_name_table_fails(self):
        # N04: the section header string table must lie wholly inside the file.
        data = bytearray(self.libs["honest"])
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, _e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        header = e_shoff + e_shstrndx * e_shentsize
        sh_offset = struct.unpack_from("<Q", data, header + 24)[0]
        struct.pack_into("<Q", data, header + 32, (len(data) - sh_offset) + 1)  # sh_size, one byte past EOF
        apk = self.apk_bytes("shstrtab_past_eof", bytes(data))
        self.assert_problems(apk, ["%s has a truncated section header string table" % NATIVE_ENTRY])

    def test_gnu_hash_header_outside_file_fails(self):
        # N06: the GNU hash reader itself refuses a header that is not wholly inside the file.
        # Through an APK, mapping the 16-byte header through PT_LOAD refuses it first.
        honest = self.libs["honest"]
        for missing in (1, 12, 15):
            with self.subTest(missing=missing):
                data = honest[:0x248 + 16 - missing]
                with self.assertRaises(calls.DynamicTableError) as cm:
                    calls._gnu_hash_symbol_count(data, 0x248)
                self.assertEqual(str(cm.exception), "the DT_GNU_HASH header is truncated")

    def test_gnu_hash_shared_chains_over_limit_fails(self):
        # N09: many buckets that share one chain may not read more chain words than the file can hold.
        data = bytearray(self.libs["honest"])
        gnu_off = len(data)
        nbuckets = 8
        # Eight buckets start at symbol 1; the chain is one unterminated word followed by an end word.
        data += struct.pack("<IIII", nbuckets, 1, 0, 0) + struct.pack("<I", 1) * nbuckets
        data += struct.pack("<II", 0, 1)
        entry = self.dyn_entry(self.libs["honest"], 0x6FFFFEF5)
        struct.pack_into("<qQ", data, entry, 0x6FFFFEF5, gnu_off)
        first_load = [off for off, p_type in self.program_headers(data) if p_type == 1][0]
        self.assertEqual(struct.unpack_from("<QQ", data, first_load + 8), (0, 0))  # p_offset, p_vaddr
        struct.pack_into("<QQ", data, first_load + 32, len(data), len(data))  # p_filesz, p_memsz
        # Control: with one bucket the same chain gives three symbols, and the library passes.
        control = bytearray(data)
        for i in range(1, nbuckets):
            struct.pack_into("<I", control, gnu_off + 16 + i * 4, 0)
        self.assertEqual(calls.native_jni_export_problems(self.apk_bytes("gnu_shared_one", bytes(control))), [])
        self.assert_unreadable("gnu_shared_many", bytes(data), "the DT_GNU_HASH chains do not end")

    def test_huge_section_header_offset_fails(self):
        # An e_shoff of 2**63 or more is refused with a problem entry, not an OverflowError.
        for e_shoff in (2**63, 2**64 - 1):
            with self.subTest(e_shoff=e_shoff):
                data = bytearray(self.libs["honest"])
                struct.pack_into("<Q", data, 40, e_shoff)
                apk = self.apk_bytes("shoff_%x" % e_shoff, bytes(data))
                self.assert_problems(apk, ["%s has a truncated section header table" % NATIVE_ENTRY])


    def test_sysv_hash_bucket_or_chain_past_nchain_fails(self):
        # Claude finding: DT_HASH buckets and chains must not index at or past nchain.
        honest = self.libs["honest"]
        with self.subTest(case="bucket_past_nchain"):
            data = bytearray(self.with_sysv_hash(honest, 3))
            struct.pack_into("<I", data, 0x2B4 + 8, 3)  # buckets[0] == nchain
            self.assert_unreadable("sysv_bucket_oob", bytes(data), "DT_HASH bucket points outside nchain")
        with self.subTest(case="chain_past_nchain"):
            data = bytearray(self.with_sysv_hash(honest, 3))
            struct.pack_into("<IIII", data, 0x2B4 + 8, 1, 0, 3, 0)  # buckets[0]=1, chains[1]==nchain
            self.assert_unreadable("sysv_chain_oob", bytes(data), "DT_HASH chain points outside nchain")
        with self.subTest(case="dt_hash_only_hidden_export"):
            # Lower nchain from 3 to 2, shrink .dynsym to match, and point chains[1] at hidden symbol 2.
            data = bytearray(self.libs["extra"])
            entry, gnu_off = self.dyn_tags(data)[0x6FFFFEF5]
            struct.pack_into("<q", data, entry, 4)  # DT_GNU_HASH -> DT_HASH
            struct.pack_into("<IIIIII", data, gnu_off, 1, 2, 1, 0, 2, 0)
            struct.pack_into("<Q", data, self.section_header(data, b".dynsym") + 32, 2 * 24)
            self.assert_unreadable("sysv_hidden_extra", bytes(data), "DT_HASH chain points outside nchain")

    def test_sysv_hash_without_buckets_fails(self):
        # A DT_HASH table with nbucket == 0 is refused.
        data = bytearray(self.with_sysv_hash(self.libs["honest"], 3))
        struct.pack_into("<I", data, 0x2B4, 0)  # nbucket = 0
        self.assert_unreadable("sysv_nbucket_0", bytes(data), "DT_HASH has no buckets")

    def test_sysv_hash_only_library_fails(self):
        # All pinned builds use DT_GNU_HASH; a DT_HASH-only library is refused even with valid chains.
        data = bytearray(self.libs["honest"])
        entry, gnu_off = self.dyn_tags(data)[0x6FFFFEF5]
        struct.pack_into("<q", data, entry, 4)  # DT_GNU_HASH -> DT_HASH
        struct.pack_into("<IIIIII", data, gnu_off, 1, 3, 1, 0, 2, 0)
        self.assert_unreadable("sysv_only", bytes(data), "its PT_DYNAMIC segment has no DT_GNU_HASH")

    def test_overlapping_pt_load_page_overlay_fails(self):
        # Claude variant (a): a second PT_LOAD in the same mapped page as the tables is refused,
        # even when its exact [p_vaddr, p_vaddr + p_memsz) does not intersect the first PT_LOAD.
        honest = self.libs["honest"]
        spare = [off for off, p_type in self.program_headers(honest) if p_type == 0x6474E551]  # PT_GNU_STACK
        self.assertEqual(len(spare), 1)
        data = bytearray(honest)
        # First PT_LOAD covers [0x0, 0x314); place a second PT_LOAD at [0x400, 0x500) in page 0x0.
        struct.pack_into("<IIQQQQQQ", data, spare[0], 1, 4, 0x400, 0x400, 0x400, 0x100, 0x100, 0x1000)
        self.assert_unreadable("pt_load_page_overlay", bytes(data),
                               "PT_LOAD segments have overlapping mapped pages")

    def test_pt_load_filesz_larger_than_memsz_fails(self):
        # A PT_LOAD segment with p_filesz > p_memsz is refused.
        honest = self.libs["honest"]
        first_load = [off for off, p_type in self.program_headers(honest) if p_type == 1][0]
        data = bytearray(honest)
        memsz = struct.unpack_from("<Q", data, first_load + 40)[0]
        struct.pack_into("<Q", data, first_load + 40, memsz - 1)
        self.assert_unreadable("pt_load_filesz_gt_memsz", bytes(data),
                               "a PT_LOAD segment has p_filesz larger than p_memsz")

    def test_pt_phdr_mismatch_or_duplicate_fails(self):
        # Claude variant (b): if PT_PHDR is present, there may be only one and it must match e_phoff/size.
        honest = self.libs["honest"]
        phdr_offs = [off for off, p_type in self.program_headers(honest) if p_type == 6]
        self.assertEqual(len(phdr_offs), 1)
        phdr = phdr_offs[0]
        with self.subTest(case="wrong_offset"):
            data = bytearray(honest)
            struct.pack_into("<QQ", data, phdr + 8, 0x48, 0x48)  # p_offset, p_vaddr shifted from 0x40
            self.assert_unreadable("pt_phdr_offset", bytes(data),
                                   "its PT_PHDR segment does not match its program header table")
        with self.subTest(case="wrong_vaddr"):
            data = bytearray(honest)
            struct.pack_into("<Q", data, phdr + 16, 0x48)  # p_vaddr shifted while p_offset stays 0x40
            self.assert_unreadable("pt_phdr_vaddr", bytes(data),
                                   "its PT_PHDR segment does not match its program header table")
        with self.subTest(case="wrong_size"):
            data = bytearray(honest)
            sz = struct.unpack_from("<Q", data, phdr + 32)[0]
            struct.pack_into("<QQ", data, phdr + 32, sz - 56, sz - 56)  # p_filesz, p_memsz
            self.assert_unreadable("pt_phdr_size", bytes(data),
                                   "its PT_PHDR segment does not match its program header table")
        with self.subTest(case="duplicate_pt_phdr"):
            spare = [off for off, p_type in self.program_headers(honest) if p_type == 0x6474E551]
            self.assertEqual(len(spare), 1)
            data = bytearray(honest)
            data[spare[0]:spare[0] + 56] = honest[phdr:phdr + 56]
            self.assert_unreadable("pt_phdr_dup", bytes(data), "it has more than one PT_PHDR segment")

    def test_pt_load_overlap_only_through_memsz_fails(self):
        # X04: the overlap check uses p_memsz. This PT_LOAD has no file bytes but its memory
        # range overlaps the page that holds the dynamic tables.
        data = bytearray(self.libs["honest"])
        spare = [off for off, p_type in self.program_headers(data) if p_type == 0x6474E551]  # PT_GNU_STACK
        self.assertEqual(len(spare), 1)
        struct.pack_into("<IIQQQQQQ", data, spare[0], 1, 0, 0, 0x200, 0x200, 0, 0x48, 0x1000)
        self.assert_unreadable("pt_load_memsz_overlap", bytes(data),
                               "PT_LOAD segments have overlapping mapped pages")

    def test_sysv_hash_table_not_wholly_in_pt_load_fails(self):
        # X01: the whole DT_HASH table, not only its header, must lie inside one PT_LOAD segment.
        data = bytearray(self.with_sysv_hash(self.libs["honest"], 3))
        self.assertEqual(calls.native_jni_export_problems(self.apk_bytes("sysv_mapped", bytes(data))), [])
        # Append a copy of the valid table and map it on a separate page.
        table = bytes(data[0x2B4:0x2B4 + 8 + 4 * (1 + 3)])
        new_off = len(data)
        data.extend(table)
        new_vaddr = 0x10000 + new_off % 0x1000
        entry = self.dyn_entry(data, 4)
        struct.pack_into("<qQ", data, entry, 4, new_vaddr)
        spare = [off for off, p_type in self.program_headers(data) if p_type == 0x6474E551]  # PT_GNU_STACK
        self.assertEqual(len(spare), 1)
        struct.pack_into("<IIQQQQQQ", data, spare[0], 1, 4, new_off, new_vaddr, new_vaddr,
                         len(table), len(table), 0x1000)
        self.assertEqual(calls.native_jni_export_problems(self.apk_bytes("sysv_new_page", bytes(data))), [])
        struct.pack_into("<QQ", data, spare[0] + 32, 8, 8)  # p_filesz, p_memsz hold only the header
        self.assertLessEqual(new_off + len(table), len(data))
        self.assert_unreadable("sysv_only_header_mapped", bytes(data),
                               "DT_HASH is outside every PT_LOAD segment")

    def test_pt_phdr_memsz_only_mismatch_fails(self):
        # PT_PHDR p_memsz must match the program header table even when p_filesz matches.
        honest = self.libs["honest"]
        phdr_offs = [off for off, p_type in self.program_headers(honest) if p_type == 6]
        self.assertEqual(len(phdr_offs), 1)
        phdr = phdr_offs[0]
        for delta in (-56, 56):
            with self.subTest(delta=delta):
                data = bytearray(honest)
                filesz, memsz = struct.unpack_from("<QQ", data, phdr + 32)
                struct.pack_into("<Q", data, phdr + 40, memsz + delta)  # p_memsz only
                self.assertEqual(struct.unpack_from("<Q", data, phdr + 32)[0], filesz)
                self.assert_unreadable("pt_phdr_memsz_%s" % ("less" if delta < 0 else "more"), bytes(data),
                                       "its PT_PHDR segment does not match its program header table")


class BaselineDirtyTreePins(unittest.TestCase):
    def git(self, repo, *args):
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            check=True, capture_output=True, text=True, env=identity_env(),
        ).stdout

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="baseline-dirty-pins-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.trusted = self.tmp / "trusted"
        self.pr = self.tmp / "pr"
        self.trusted.mkdir()
        self.git(self.trusted, "init", "-q")
        manifest = "tools/gradle/guard-baseline.sha256"
        for rel in (manifest,) + tuple(baseline.REQUIRED):
            src = ROOT / rel
            if not src.is_file():
                src = ROOT / "tools/gradle/guard-baseline-fixtures" / pathlib.Path(rel).name
            dest = self.trusted / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
        shutil.copyfile(ROOT / "tools/gradle/verify_guard_baseline.py",
                        self.trusted / "tools/gradle/verify_guard_baseline.py")
        self.git(self.trusted, "add", "-A")
        self.git(self.trusted, "-c", "commit.gpgsign=false", "commit", "-qm", "scratch")
        shutil.copytree(self.trusted, self.pr)
        self.assertEqual(self.git(self.pr, "status", "--porcelain"), "")
        self.assertEqual(baseline.problems(self.pr, self.trusted), [])
        clean = self.run_baseline()
        self.assertEqual((clean.returncode, clean.stdout), (0, "GUARD-BASELINE VERIFY OK\n"), clean.stderr)

    def run_baseline(self):
        return subprocess.run(
            [sys.executable, "-B", str(self.trusted / "tools/gradle/verify_guard_baseline.py"),
             "--pr", str(self.pr), "--trusted", str(self.trusted)],
            capture_output=True, text=True, timeout=60,
        )

    def assert_dirty_rejected(self, status):
        self.assertEqual(self.git(self.pr, "status", "--porcelain"), status)
        self.assertEqual(baseline.problems(self.pr, self.trusted), [DIRTY])
        result = self.run_baseline()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "GUARD-BASELINE VERIFY FAIL: " + DIRTY + "\n")

    def test_modified_tracked_voice_file_fails(self):
        path = self.pr / VOICE_FILE
        path.write_bytes(path.read_bytes() + b"\n// uncommitted change\n")
        self.assert_dirty_rejected(" M " + VOICE_FILE + "\n")

    def test_untracked_voice_file_fails(self):
        rel = "android-voice-research/app/src/main/cpp/untracked_input.cpp"
        (self.pr / rel).write_text("// untracked input\n", encoding="utf-8")
        self.assert_dirty_rejected("?? " + rel + "\n")

    def test_non_git_pr_directory_fails(self):
        # B9: if git status fails, the tree must not be treated as clean.
        nongit = self.tmp / "not-a-repo"
        nongit.mkdir()
        probe = subprocess.run(["git", "-C", str(nongit), "rev-parse", "--show-toplevel"],
                               capture_output=True, text=True, env=identity_env())
        self.assertNotEqual(probe.returncode, 0, "temp dir is inside a git repository")
        self.assertEqual(baseline.problems(nongit, self.trusted), [NO_STATUS])
        result = subprocess.run(
            [sys.executable, "-B", str(self.trusted / "tools/gradle/verify_guard_baseline.py"),
             "--pr", str(nongit), "--trusted", str(self.trusted)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "GUARD-BASELINE VERIFY FAIL: " + NO_STATUS + "\n")

    def test_modified_tracked_file_outside_voice_tree_fails(self):
        # Pluto (2): the dirty check reads the whole working tree, not only android-voice-research.
        rel = "tools/gradle/verify_guard_baseline.py"
        path = self.pr / rel
        path.write_bytes(path.read_bytes() + b"\n# uncommitted change\n")
        self.assert_dirty_rejected(" M " + rel + "\n")

    def test_untracked_file_outside_voice_tree_fails(self):
        # Pluto (2): an untracked file at the top of the tree is refused too.
        rel = "untracked_outside_voice.txt"
        (self.pr / rel).write_text("untracked input\n", encoding="utf-8")
        self.assert_dirty_rejected("?? " + rel + "\n")

    def test_failed_ignored_files_status_fails(self):
        # If the second git status call (git status --ignored) fails, the ignored-file check
        # must not treat android-voice-research as free of ignored files.
        no_ignored = "cannot read ignored files under android-voice-research"
        real_git = baseline._git
        seen = []

        def git_with_failing_ignored_status(repo, *args):
            result = real_git(repo, *args)
            if args[:2] == ("status", "--porcelain"):
                seen.append(args)
                if "--ignored" in args:
                    return subprocess.CompletedProcess(result.args, 128, b"", b"fatal: simulated failure")
            return result

        with mock.patch.object(baseline, "_git", side_effect=git_with_failing_ignored_status):
            self.assertEqual(baseline.problems(self.pr, self.trusted), [no_ignored])
        # The plain status call succeeded first, so the failure came from the --ignored call.
        self.assertEqual(seen[0], ("status", "--porcelain"))
        self.assertIn("--ignored", seen[1])

        real_run = subprocess.run

        def run_with_failing_ignored_status(cmd, *args, **kwargs):
            result = real_run(cmd, *args, **kwargs)
            if isinstance(cmd, list) and cmd[:2] == ["git", "-C"] and "--ignored" in cmd:
                return subprocess.CompletedProcess(cmd, 128, b"", b"fatal: simulated failure")
            return result

        output = io.StringIO()
        with mock.patch.object(baseline.subprocess, "run", side_effect=run_with_failing_ignored_status):
            with contextlib.redirect_stdout(output):
                code = baseline.main(["--pr", str(self.pr), "--trusted", str(self.trusted)])
        self.assertEqual((code, output.getvalue()), (1, "GUARD-BASELINE VERIFY FAIL: " + no_ignored + "\n"))
        # Without the simulated failure the same tree still passes.
        self.assertEqual(baseline.problems(self.pr, self.trusted), [])


if __name__ == "__main__":
    unittest.main()
