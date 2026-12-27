#
# clamav config files
#

install(
    FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/clamd.conf.sample
    DESTINATION
        ${APP_CONFIG_DIRECTORY}
    COMPONENT programs)

install(
    FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/freshclam.conf.sample
    DESTINATION
        ${APP_CONFIG_DIRECTORY}
    COMPONENT programs)

if(ENABLE_MILTER)
    install(
        FILES
            ${CMAKE_CURRENT_SOURCE_DIR}/clamav-milter.conf.sample
        DESTINATION
            ${APP_CONFIG_DIRECTORY}
        COMPONENT programs)
endif()

# clamonacc's own configuration file, installed beside clamd.conf.sample.
if(C_LINUX AND ENABLE_CLAMONACC)
    install(
        FILES
            ${CMAKE_CURRENT_SOURCE_DIR}/clamonacc.conf.sample
        DESTINATION
            ${APP_CONFIG_DIRECTORY}
        COMPONENT programs)
endif()
