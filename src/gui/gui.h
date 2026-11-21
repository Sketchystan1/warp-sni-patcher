#pragma once

#include "../patcher.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace warp {

// Fields are trimmed by the GUI. A checked empty field remains a request so
// hostname validation reports it instead of silently skipping that component.
inline PatchOptions SelectedPatchOptions(const std::string& target,
    bool patch_sni, const std::string& sni,
    bool patch_registration, const std::string& registration,
    bool patch_zero_trust, const std::string& zero_trust) {
    PatchOptions options;
    options.target_path = target;
    if (patch_sni) options.masque_host = sni;
    if (patch_registration) options.reg_api_host = registration;
    if (patch_zero_trust)
        options.reg_zt_host = zero_trust.empty() ? registration : zero_trust;
    return options;
}

int RunGui(int argc, char** argv);

} // namespace warp

#ifdef _WIN32
int RunGui(HINSTANCE hInstance, int nCmdShow, int argc, char** argv);
#endif
