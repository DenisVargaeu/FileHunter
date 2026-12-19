cmake_minimum_required(VERSION 3.16)
project(FileHunter
    VERSION 1.1.0
    DESCRIPTION "High-Performance CLI File Search Engine"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)
include(CTest)

find_package(Threads REQUIRED)

# Core library
add_library(filehunter_core STATIC
    src/filters.cpp
    src/search.cpp
    src/scanner.cpp
    src/formatter.cpp
    src/tui.cpp
)

target_include_directories(filehunter_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(filehunter_core
    PUBLIC
        Threads::Threads
)

target_compile_definitions(filehunter_core
    PUBLIC
        FILEHUNTER_VERSION="${PROJECT_VERSION}"
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(filehunter_core PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
    )
endif()

# CLI executable
add_executable(filehunter
    src/main.cpp
)

target_link_libraries(filehunter
    PRIVATE
        filehunter_core
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(filehunter PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wshadow
    )
endif()

# Install target
install(TARGETS filehunter
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# Unit and integration tests
if(BUILD_TESTING)
    add_executable(filehunter_tests
        tests/test_main.cpp
    )
    target_link_libraries(filehunter_tests
        PRIVATE
            filehunter_core
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(filehunter_tests PRIVATE
            -Wall
            -Wextra
            -Wpedantic
        )
    endif()
    add_test(NAME filehunter_tests COMMAND filehunter_tests)
endif()
