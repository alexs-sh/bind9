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
                sh '''
                    ruff check . > ruff-report.txt 2>&1 || true
                    cat ruff-report.txt
                '''
            }
        }

        stage('Lint: C') {
            steps {
                sh '''
                    cppcheck -j $(nproc) --suppress=unknownMacro -i "$BUILD_DIR" . > cppcheck-report.txt 2>&1 || true
                    cat cppcheck-report.txt
                '''
            }
        }

        stage('Format: C') {
            steps {
                sh '''
                    find . -path "./$BUILD_DIR" -prune -o \\( -name '*.c' -o -name '*.h' \\) -print \\
                        | xargs clang-format --dry-run --Werror > clang-format-report.txt 2>&1 || true
                    cat clang-format-report.txt
                '''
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
        }

        stage('Test') {
            steps {
                sh 'meson test -C "$BUILD_DIR" --print-errorlogs'
            }
        }
    }

    post {
        always {
            junit allowEmptyResults: true, testResults: "${BUILD_DIR}/meson-logs/testlog.junit.xml"
            archiveArtifacts artifacts: "${BUILD_DIR}/meson-logs/**, ruff-report.txt, cppcheck-report.txt, clang-format-report.txt", allowEmptyArchive: true
        }
    }
}
