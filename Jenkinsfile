pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 60, unit: 'MINUTES')
        disableConcurrentBuilds()
    }

    environment {
        BUILD_DIR = 'build'
    }

    stages {
        stage('Clean workspace') {
            steps {
                cleanWs()
            }
        }

        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Lint: Python') {
            steps {
                warnError(message: 'Python lint issues found') {
                    sh 'ruff check . > ruff-report.txt 2>&1'
                }
                sh 'cat ruff-report.txt'
            }
            post {
                success {
                    publishChecks name: 'Lint: Python', title: 'ruff', summary: 'No lint issues found', conclusion: 'SUCCESS'
                }
                unstable {
                    publishChecks name: 'Lint: Python', title: 'ruff', summary: 'Lint issues found', text: readFile('ruff-report.txt'), conclusion: 'NEUTRAL'
                }
                failure {
                    publishChecks name: 'Lint: Python', title: 'ruff', summary: 'Stage failed to run', conclusion: 'FAILURE'
                }
            }
        }

        stage('Lint: C') {
            steps {
                warnError(message: 'C lint issues found') {
                    sh 'cppcheck -j $(nproc) --error-exitcode=1 --suppress=unknownMacro -i "$BUILD_DIR" . > cppcheck-report.txt 2>&1'
                }
                sh 'cat cppcheck-report.txt'
            }
            post {
                success {
                    publishChecks name: 'Lint: C', title: 'cppcheck', summary: 'No lint issues found', conclusion: 'SUCCESS'
                }
                unstable {
                    publishChecks name: 'Lint: C', title: 'cppcheck', summary: 'Lint issues found', text: readFile('cppcheck-report.txt'), conclusion: 'NEUTRAL'
                }
                failure {
                    publishChecks name: 'Lint: C', title: 'cppcheck', summary: 'Stage failed to run', conclusion: 'FAILURE'
                }
            }
        }

        stage('Format: C') {
            steps {
                warnError(message: 'C formatting issues found') {
                    sh '''
                        find . -path "./$BUILD_DIR" -prune -o \\( -name '*.c' -o -name '*.h' \\) -print \\
                            | xargs clang-format --dry-run --Werror > clang-format-report.txt 2>&1
                    '''
                }
                sh 'cat clang-format-report.txt'
            }
            post {
                success {
                    publishChecks name: 'Format: C', title: 'clang-format', summary: 'No formatting issues found', conclusion: 'SUCCESS'
                }
                unstable {
                    publishChecks name: 'Format: C', title: 'clang-format', summary: 'Formatting issues found', text: readFile('clang-format-report.txt'), conclusion: 'NEUTRAL'
                }
                failure {
                    publishChecks name: 'Format: C', title: 'clang-format', summary: 'Stage failed to run', conclusion: 'FAILURE'
                }
            }
        }

        stage('Setup') {
            steps {
                sh 'meson setup "$BUILD_DIR" -Dcmocka=enabled -Djemalloc=enabled'
            }
        }

        stage('Build') {
            steps {
                sh 'meson compile -C "$BUILD_DIR"'
            }
            post {
                success {
                    publishChecks name: 'Build', title: 'meson compile', conclusion: 'SUCCESS'
                }
                failure {
                    publishChecks name: 'Build', title: 'meson compile', summary: 'Build failed', conclusion: 'FAILURE'
                }
            }
        }

        stage('Test') {
            steps {
                sh 'meson test -C "$BUILD_DIR" --print-errorlogs'
            }
            post {
                success {
                    publishChecks name: 'Test', title: 'meson test', conclusion: 'SUCCESS'
                }
                unstable {
                    publishChecks name: 'Test', title: 'meson test', summary: 'Some tests failed', conclusion: 'FAILURE'
                }
                failure {
                    publishChecks name: 'Test', title: 'meson test', summary: 'Test stage failed to run', conclusion: 'FAILURE'
                }
            }
        }
    }

    post {
        always {
            junit allowEmptyResults: true, testResults: "${BUILD_DIR}/meson-logs/testlog.junit.xml"
            archiveArtifacts artifacts: "${BUILD_DIR}/meson-logs/**, ruff-report.txt, cppcheck-report.txt, clang-format-report.txt", allowEmptyArchive: true
            publishChecks name: 'CI', title: 'Jenkins pipeline', conclusion: currentBuild.currentResult == 'SUCCESS' ? 'SUCCESS' : (currentBuild.currentResult == 'UNSTABLE' ? 'NEUTRAL' : 'FAILURE')
        }
    }
}
