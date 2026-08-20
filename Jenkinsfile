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
                script {
                    def failed = (sh(script: 'ruff check . > ruff-report.txt 2>&1', returnStatus: true) != 0)
                    sh 'cat ruff-report.txt'
                    if (failed) {
                        unstable('Python lint issues found')
                        publishChecks name: 'Lint: Python', title: 'ruff', summary: 'Lint issues found', text: readFile('ruff-report.txt'), conclusion: 'NEUTRAL'
                    } else {
                        publishChecks name: 'Lint: Python', title: 'ruff', summary: 'No lint issues found', conclusion: 'SUCCESS'
                    }
                }
            }
        }

        stage('Lint: C') {
            steps {
                script {
                    def failed = (sh(script: 'cppcheck -j $(nproc) --error-exitcode=1 --suppress=unknownMacro -i "$BUILD_DIR" . > cppcheck-report.txt 2>&1', returnStatus: true) != 0)
                    sh 'cat cppcheck-report.txt'
                    if (failed) {
                        unstable('C lint issues found')
                        publishChecks name: 'Lint: C', title: 'cppcheck', summary: 'Lint issues found', text: readFile('cppcheck-report.txt'), conclusion: 'NEUTRAL'
                    } else {
                        publishChecks name: 'Lint: C', title: 'cppcheck', summary: 'No lint issues found', conclusion: 'SUCCESS'
                    }
                }
            }
        }

        stage('Format: C') {
            steps {
                script {
                    def failed = (sh(script: '''
                        find . -path "./$BUILD_DIR" -prune -o \\( -name '*.c' -o -name '*.h' \\) -print \\
                            | xargs clang-format --dry-run --Werror > clang-format-report.txt 2>&1
                    ''', returnStatus: true) != 0)
                    sh 'cat clang-format-report.txt'
                    if (failed) {
                        unstable('C formatting issues found')
                        publishChecks name: 'Format: C', title: 'clang-format', summary: 'Formatting issues found', text: readFile('clang-format-report.txt'), conclusion: 'NEUTRAL'
                    } else {
                        publishChecks name: 'Format: C', title: 'clang-format', summary: 'No formatting issues found', conclusion: 'SUCCESS'
                    }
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
                script {
                    try {
                        sh 'meson compile -C "$BUILD_DIR"'
                        publishChecks name: 'Build', title: 'meson compile', conclusion: 'SUCCESS'
                    } catch (err) {
                        publishChecks name: 'Build', title: 'meson compile', summary: 'Build failed', conclusion: 'FAILURE'
                        throw err
                    }
                }
            }
        }

        stage('Test') {
            steps {
                script {
                    try {
                        sh 'meson test -C "$BUILD_DIR" --print-errorlogs'
                        publishChecks name: 'Test', title: 'meson test', conclusion: 'SUCCESS'
                    } catch (err) {
                        publishChecks name: 'Test', title: 'meson test', summary: 'Some tests failed', conclusion: 'FAILURE'
                        throw err
                    }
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
