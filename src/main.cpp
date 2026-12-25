#include "runtime.hpp"

__attribute__((constructor))
static void alterror_entry() {
    alterror::start_runtime();
}
