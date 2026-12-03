        - name: BENCH_CONTAINER
          image: BENCH_IMAGE@sha256:BENCH_DIGEST
          command: ["/bench/BENCH_NAME", "--bench"]
          workingDir: /scratch
          env:
            - { name: TMPDIR, value: /scratch }
            - { name: CRITERION_HOME, value: /scratch/criterion }
BENCH_ENV
BENCH_PG
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
          resources:
            requests:
              cpu: "1"
              memory: 512Mi
            limits:
              memory: 2Gi
          volumeMounts:
            - { name: scratch, mountPath: /scratch }
BENCH_MOUNT
