MODDIR=${0%/*}

# Keep boot-property readers consistent with the module's locked/verified presentation.
# -n updates the value without running init property triggers.
if command -v resetprop >/dev/null 2>&1; then
    for name in ro.boot.vbmeta.device_state vendor.boot.vbmeta.device_state; do
        value=$(getprop "$name")
        [ -z "$value" ] || [ "$value" = locked ] || resetprop -n "$name" locked
    done
    for name in ro.boot.verifiedbootstate vendor.boot.verifiedbootstate; do
        value=$(getprop "$name")
        [ -z "$value" ] || [ "$value" = green ] || resetprop -n "$name" green
    done
fi
