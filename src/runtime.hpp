#pragma once

#include <string>

namespace alterror {

void start_runtime();
void enqueue_script(std::string source, std::string chunk_name = "@alterror");
bool is_attached();

} // namespace alterror
