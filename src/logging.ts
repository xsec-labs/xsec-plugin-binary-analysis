type LogContext = Record<string, boolean | number | string | undefined>;

/** Emit structured lifecycle/action logs while preserving errors and return values. */
export async function loggedAction<T>(
  event: string,
  context: LogContext,
  action: () => Promise<T>,
): Promise<T> {
  console.info(`${event}.started`, context);
  try {
    const result = await action();
    console.info(`${event}.completed`, context);
    return result;
  } catch (error) {
    console.error(`${event}.failed`, {
      ...context,
      message: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
}
