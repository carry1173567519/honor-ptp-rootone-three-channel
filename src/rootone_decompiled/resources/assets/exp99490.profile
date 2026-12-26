# CVE-2026-99490 per-kernel profile for g160d27909d27 (6.6.139, Android 15).
# Derived 2026-12-07 from bootimg-11.0.0.125/vmlinux-6.6.139.elf + BTF.
# Call sites are link-time (pre-KASLR) return addresses recorded by the kmem
# trace; globals are link-time symbols.  The engine adds the 2 MiB-aligned
# KASLR slide taken from the hid_allocate_device 0x1f00 allocation site.
release=6.6.139-android15-8-g160d27909d27-abogki586174352-4k
hid_sites=0xffffffc080ec6080,0xffffffc080ec9238
wacom_sites=0xffffffc080ef5fd0
data_sites=0xffffffc08057fe4c,0xffffffc08057fe4c
uhid_hid_driver=0xffffffc081305d90
uhid_hid_start=0xffffffc080ecd134
skb_site=0xffffffc08012c63c
hid_open_report=0xffffffc080ec4078
wacom_hid_str=0xffffffc08166cd3c
uhid_raw_request=0xffffffc080574048
selinux_state=0xffffffc0823db420
wacom_udev_list_lock=0xffffffc0822fdae8
cred_site_low21=0x3ba7c
worker_link=0xffffffc080ecd6f4
wacom_driver=0xffffffc0822fd6f0
selinux_avc=0xffffffc0823d9c00
