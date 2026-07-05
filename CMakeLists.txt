cmake_minimum_required(VERSION 3.22)
project(AudioScope LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_package(ftxui REQUIRED)
find_package(Threads REQUIRED)
find_library(PCAP_LIBRARY pcap REQUIRED)

include(CTest)

set(GOLDEN_PCAP ${CMAKE_CURRENT_BINARY_DIR}/tests/pcaps/golden.pcap)
set(GOLDEN_JSON ${CMAKE_CURRENT_BINARY_DIR}/tests/pcaps/golden.json)
add_custom_command(
  OUTPUT ${GOLDEN_PCAP} ${GOLDEN_JSON}
  COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_CURRENT_BINARY_DIR}/tests/pcaps
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/make_test_pcap.py
          ${GOLDEN_PCAP} --sidecar ${GOLDEN_JSON} --packets 1000 --seed 7
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tools/make_test_pcap.py
  VERBATIM)
add_custom_target(audioscope_golden_pcap DEPENDS ${GOLDEN_PCAP} ${GOLDEN_JSON})

add_library(audioscope_core STATIC
  src/correlator.cpp
  src/capture.cpp
  src/dashboard_format.cpp
  src/jsonl_sink.cpp
  src/rtp_parser.cpp
  src/stats_ingest.cpp
  src/stream_state.cpp
  src/stream_table.cpp
  src/timeline.cpp)
target_include_directories(audioscope_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src
                                                  ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(audioscope_core PUBLIC ${PCAP_LIBRARY} Threads::Threads)
target_compile_options(audioscope_core PRIVATE -Wall -Wextra -Werror)

add_executable(audioscope src/main.cpp)
target_sources(audioscope PRIVATE src/tui.cpp)
target_link_libraries(audioscope PRIVATE audioscope_core ftxui::screen ftxui::dom ftxui::component)
target_compile_options(audioscope PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(audioscope PRIVATE
  AUDIOSCOPE_REPORT_SCRIPT="${CMAKE_CURRENT_SOURCE_DIR}/report/audioscope_report.py")

add_executable(test_metrics tests/test_metrics.cpp)
add_dependencies(test_metrics audioscope_golden_pcap)
target_link_libraries(test_metrics PRIVATE audioscope_core)
target_compile_options(test_metrics PRIVATE -Wall -Wextra -Werror)

add_test(NAME audioscope_golden_metrics COMMAND test_metrics ${GOLDEN_PCAP} ${GOLDEN_JSON})

add_test(NAME audioscope_cli
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli.py
          $<TARGET_FILE:audioscope> ${GOLDEN_PCAP} ${GOLDEN_JSON})

add_executable(test_stream_state tests/test_stream_state.cpp)
target_link_libraries(test_stream_state PRIVATE audioscope_core)
target_compile_options(test_stream_state PRIVATE -Wall -Wextra -Werror)
add_test(NAME audioscope_stream_state COMMAND test_stream_state)

add_executable(test_rtp_parser tests/test_rtp_parser.cpp)
target_link_libraries(test_rtp_parser PRIVATE audioscope_core)
target_compile_options(test_rtp_parser PRIVATE -Wall -Wextra -Werror)
add_test(NAME audioscope_rtp_parser COMMAND test_rtp_parser)

add_executable(test_live_core tests/test_live_core.cpp)
target_link_libraries(test_live_core PRIVATE audioscope_core)
target_compile_options(test_live_core PRIVATE -Wall -Wextra -Werror)
add_test(NAME audioscope_live_core COMMAND test_live_core)
add_test(NAME audioscope_live_cli
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_live_cli.py
          $<TARGET_FILE:audioscope> ${GOLDEN_PCAP})

add_executable(test_correlator tests/test_correlator.cpp)
target_link_libraries(test_correlator PRIVATE audioscope_core)
target_compile_options(test_correlator PRIVATE -Wall -Wextra -Werror)
add_test(NAME audioscope_correlator COMMAND test_correlator)
add_test(NAME audioscope_report
  COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_report.py
          $<TARGET_FILE:audioscope>)
