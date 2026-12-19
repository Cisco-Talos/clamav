# Distributed under the OSI-approved BSD 3-Clause License.  See accompanying
# file Copyright.txt or https://cmake.org/licensing for details.

#[=======================================================================[.rst:
FindVectorscan
--------------

Finds the Vectorscan library, or the API-compatible Intel Hyperscan library.

Both install the ``hs.h`` header (usually in an ``hs/`` subdirectory) and a
``libhs`` library, and provide a ``libhs`` pkg-config module.

Imported Targets
^^^^^^^^^^^^^^^^

This module provides the following imported targets, if found:

``Vectorscan::hs``
  The Vectorscan (or Hyperscan) runtime and compiler library

Result Variables
^^^^^^^^^^^^^^^^

This will define the following variables:

``Vectorscan_FOUND``
  True if the system has the library.
``Vectorscan_VERSION``
  The version of the library which was found (from pkg-config, if available).
``Vectorscan_INCLUDE_DIRS``
  Include directories needed to use the library.
``Vectorscan_LIBRARIES``
  Libraries needed to link to the library.

Cache Variables
^^^^^^^^^^^^^^^

The following cache variables may also be set:

``Vectorscan_INCLUDE_DIR``
  The directory containing ``hs.h``.
``Vectorscan_LIBRARY``
  The path to the ``hs`` library.

#]=======================================================================]

find_package(PkgConfig QUIET)
pkg_check_modules(PC_Vectorscan QUIET libhs)

find_path(Vectorscan_INCLUDE_DIR
  NAMES hs.h
  PATHS ${PC_Vectorscan_INCLUDE_DIRS}
  PATH_SUFFIXES hs
)
find_library(Vectorscan_LIBRARY
  NAMES hs
  PATHS ${PC_Vectorscan_LIBRARY_DIRS}
)

set(Vectorscan_VERSION ${PC_Vectorscan_VERSION})

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(Vectorscan
  FOUND_VAR Vectorscan_FOUND
  REQUIRED_VARS
    Vectorscan_LIBRARY
    Vectorscan_INCLUDE_DIR
  VERSION_VAR Vectorscan_VERSION
)

if(Vectorscan_FOUND)
  set(Vectorscan_LIBRARIES ${Vectorscan_LIBRARY})
  set(Vectorscan_INCLUDE_DIRS ${Vectorscan_INCLUDE_DIR})
  set(Vectorscan_DEFINITIONS ${PC_Vectorscan_CFLAGS_OTHER})
endif()

if(Vectorscan_FOUND AND NOT TARGET Vectorscan::hs)
  add_library(Vectorscan::hs UNKNOWN IMPORTED)
  set_target_properties(Vectorscan::hs PROPERTIES
    IMPORTED_LOCATION "${Vectorscan_LIBRARY}"
    INTERFACE_COMPILE_OPTIONS "${PC_Vectorscan_CFLAGS_OTHER}"
    INTERFACE_INCLUDE_DIRECTORIES "${Vectorscan_INCLUDE_DIR}"
  )
endif()

mark_as_advanced(
  Vectorscan_INCLUDE_DIR
  Vectorscan_LIBRARY
)
